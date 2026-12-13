// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package devicenet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/indoor"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// ApplyTombstoneReplies adopts each row (deleting any matching live
// contact unless it was re-added after that deletion, merging
// ConfirmedSiblings, persisting immediately) and
// returns the IdentityPubs to ack, shared by every sync channel's
// reconciliation step (LAN's TombstoneRound, the knock-based
// contact_tombstone).
func ApplyTombstoneReplies(session *keystore.UnlockedSlot, ksPath string, rows []keystore.DeletedContact) [][]byte {
	ks := session.Identity
	var acked [][]byte
	for _, row := range rows {
		acked = append(acked, row.IdentityPub)
		if !ks.AdoptDeletedContact(row) {
			// The contact was re-added after that deletion here: it
			// stays, the row only records the deletion.
			_ = session.SaveSlot(ksPath)
			continue
		}
		idx := -1
		for i, c := range ks.ContactsSnapshot() {
			if bytes.Equal(c.IdentityPub, row.IdentityPub) {
				idx = i
				break
			}
		}
		if idx != -1 {
			if ks.IsDuress {
				if session.EmptyPlainContact(idx) == nil {
					_ = session.SaveSlot(ksPath)
				}
			} else {
				duressIdx, duressKi, duressPlain, hadMirror, err := session.EmptyMirroredContact(idx)
				if err == nil {
					if hadMirror {
						_ = session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
					} else {
						_ = session.SaveSlot(ksPath)
					}
				}
			}
		} else {
			_ = session.SaveSlot(ksPath)
		}
	}
	return acked
}

// ConfirmTombstoneAcked records, on this identity's own tombstone rows,
// that the device peerDeviceID adopted every IdentityPub in acked, and
// saves.
func ConfirmTombstoneAcked(session *keystore.UnlockedSlot, ksPath string, acked [][]byte, peerDeviceID []byte) {
	for _, pub := range acked {
		session.Identity.ConfirmSiblingForDeletion(pub, peerDeviceID)
	}
	_ = session.SaveSlot(ksPath)
}

// ContactTombstoneAckKnock builds a "contact_tombstone_ack" knock of ks
// carrying acked (JSON of the adopted IdentityPubs) for the sibling
// device at addr.
func ContactTombstoneAckKnock(ks *keystore.Keystore, addr string, acked []byte) (string, error) {
	return ks.SealKnockTo(ks.IdentityPubKey(), addr, shared.KnockPayload{
		Type:             "contact_tombstone_ack",
		FromUsername:     ks.Username,
		FromIdentityPub:  ks.IdentityPubKey(),
		TargetDeviceID:   ks.DeviceID,
		ContactTombstone: &shared.ContactTombstonePayload{Acked: acked},
	})
}

// BuildTombstoneRound builds the 3-step deletion-reconciliation
// callbacks (indoor.TombstoneRound) shared by every sync channel (LAN
// session, knock-based device_sync): ComputeReplies answers a peer's
// live contacts with this identity's own tombstone rows for any
// already-deleted IdentityPub among them; ApplyAndAck adopts a peer's
// reply rows, deleting any still-live local copy, persisting the change
// immediately (so a later step in the same sync sees it); ConfirmAcked
// records, on this identity's own rows, that the peer has adopted
// whatever it just acked.
func BuildTombstoneRound(session *keystore.UnlockedSlot, ksPath string) indoor.TombstoneRound {
	ks := session.Identity
	return indoor.TombstoneRound{
		ComputeReplies: func(peerContacts []keystore.Contact) []keystore.DeletedContact {
			var out []keystore.DeletedContact
			for _, c := range peerContacts {
				if row, ok := ks.DeletedContactRow(c.IdentityPub); ok {
					out = append(out, row)
				}
			}
			return out
		},
		ApplyAndAck: func(replies []keystore.DeletedContact) [][]byte {
			return ApplyTombstoneReplies(session, ksPath, replies)
		},
		ConfirmAcked: func(acked [][]byte, peerDeviceID []byte) {
			for _, pub := range acked {
				ks.ConfirmSiblingForDeletion(pub, peerDeviceID)
			}
		},
	}
}

// runSync runs the LAN window of an indoor sync (indoor.RunSync).
var runSync = indoor.RunSync

// IndoorPrompts are the parts of an indoor sync, or of the entry of a
// device into a network (ShowCode and AskCode only), that involve the
// user.
type IndoorPrompts struct {
	// OnSigned reports the siblings this device signed (SignSiblings).
	OnSigned func(labels []string)
	// OnBacks reports the silent siblings the sync brought back.
	OnBacks func(backs [][]byte)
	// ShowCode shows, on the device to confirm, the code to type on the
	// other device.
	ShowCode func(code string)
	// AskCode asks, on the valid device, the code shown on the device
	// named label; wrong tells the previous one did not match. An error
	// cancels.
	AskCode func(label string, wrong bool) (string, error)
}

// IndoorResult is how an indoor sync ended.
type IndoorResult int

const (
	// IndoorSynced: the two devices exchanged their data.
	IndoorSynced IndoorResult = iota
	// IndoorConfirmedPeer: this device confirmed the other with its code.
	IndoorConfirmedPeer
	// IndoorConfirmedHere: the other device confirmed this one.
	IndoorConfirmedHere
	// IndoorNotConfirmed: the code was not typed or did not match.
	IndoorNotConfirmed
	// IndoorPeerWaits: this device already confirmed the other, which
	// still needs the confirmations of the other devices.
	IndoorPeerWaits
	// IndoorSelfWaits: the other device already confirmed this one, which
	// still needs the confirmations of the other devices.
	IndoorSelfWaits
	// IndoorOtherNetwork: the two devices are valid in the identity but
	// in different networks: nothing passes between them.
	IndoorOtherNetwork
)

// IndoorOutcome is the result of an indoor sync and the name of the
// other device, when known.
type IndoorOutcome struct {
	Result IndoorResult
	Label  string
	// OtherNetwork: the confirmation was of a device of another network,
	// in the identity only.
	OtherNetwork bool
}

// Errors of an indoor sync between devices that cannot confirm each
// other.
var (
	ErrIndoorBothToConfirm = errors.New("indoor: both devices to confirm")
	ErrIndoorApart         = errors.New("indoor: devices not valid for each other")
)

// indoorStatus is what each side tells the other after the hellos.
type indoorStatus struct {
	SelfValid         bool `json:"self_valid"`
	SelfIdentityValid bool `json:"self_identity_valid"`
	PeerValid         bool `json:"peer_valid"`
	PeerConfirmed     bool `json:"peer_confirmed"`
	PeerInNetwork     bool `json:"peer_in_network"`
}

// indoorResult is the last message of a confirmation in an indoor sync:
// once confirmed, the confirmer's record for the identity and, for a
// device of its network, its sibling list, so the device just confirmed
// takes its own confirmation, and the network, at once. OtherNetwork: the
// confirmation was in the identity only.
type indoorResult struct {
	Confirmed    bool                    `json:"confirmed"`
	OtherNetwork bool                    `json:"other_network,omitempty"`
	Siblings     []keystore.SiblingEntry `json:"siblings,omitempty"`
	Record       *keystore.DeviceRecord  `json:"record,omitempty"`
}

// exchangeJSON sends v and decodes the peer's own into out.
func exchangeJSON(c *indoor.Conversation, aad string, v, out any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	peer, err := c.Exchange(aad, raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(peer, out)
}

// indoorGate is the gate of an indoor sync of a real identity: both
// sides prove their file device key; two devices valid in the network
// and in the identity go on to the full exchange, otherwise the device
// to confirm sends only its card and the valid one asks for the code
// shown on it (keystore.TakeIndoorCard, ConfirmSibling). out receives
// the outcome.
func indoorGate(session *keystore.UnlockedSlot, ksPath, netPassword string, p IndoorPrompts, out *IndoorOutcome) indoor.Gate {
	return func(c *indoor.Conversation) (bool, error) {
		hello, err := session.IndoorHello(c.Initiator, c.Transcript)
		if err != nil {
			return false, err
		}
		var peerHello keystore.IndoorHello
		if err := exchangeJSON(c, "hello", hello, &peerHello); err != nil {
			return false, err
		}
		peer, err := session.CheckIndoorHello(peerHello, !c.Initiator, c.Transcript)
		if err != nil {
			return false, err
		}
		out.Label = peer.Label
		me := indoorStatus{SelfValid: session.IndoorSelfValid(), SelfIdentityValid: session.IndoorIdentityValid(),
			PeerValid: peer.Valid, PeerConfirmed: peer.CodeConfirmed, PeerInNetwork: peer.InNetwork}
		var them indoorStatus
		if err := exchangeJSON(c, "status", me, &them); err != nil {
			return false, err
		}
		if me.SelfValid && me.PeerValid && them.SelfValid && them.PeerValid {
			out.Result = IndoorSynced
			return true, nil
		}

		// Confirmation: each side sends its card; a device of this network
		// is to confirm while it is not valid here in the network and in
		// the identity, a device of another network while it is not valid
		// here in the identity.
		card, err := session.IndoorCard()
		if err != nil {
			return false, err
		}
		var peerCard *keystore.IndoorCard
		if err := exchangeJSON(c, "card", &card, &peerCard); err != nil {
			return false, err
		}
		peerInNet, peerHeld := false, false
		if peerCard != nil {
			if out.Label == "" {
				out.Label = peerCard.Entry.Label
			}
			peerInNet = me.PeerInNetwork || session.CardInNetwork(*peerCard)
			peerHeld = session.CardIdentityValid(*peerCard)
		}
		toConfirm := peerCard != nil && !me.PeerConfirmed && (peerInNet && !me.PeerValid || !peerInNet && !peerHeld)
		var sealed string
		var peerID []byte
		inNet := false
		if me.SelfIdentityValid && toConfirm {
			peerID, sealed, inNet, err = session.TakeIndoorCard(ksPath, peerHello, *peerCard)
			if err != nil {
				return false, err
			}
		}
		var peerSealed string
		if err := exchangeJSON(c, "challenge", sealed, &peerSealed); err != nil {
			return false, err
		}
		c.Extend(time.Duration(keymodel.ChallengeLifetime)*time.Second + time.Minute)
		if peerSealed != "" {
			code, err := session.ConfirmationCode(peerSealed)
			if err != nil {
				return false, err
			}
			if p.ShowCode != nil {
				p.ShowCode(code)
			}
		}
		confirmed := false
		if sealed != "" && p.AskCode != nil {
			wrong := false
			for {
				code, err := p.AskCode(out.Label, wrong)
				if err != nil {
					break
				}
				if inNet {
					err = session.ConfirmSibling(ksPath, netPassword, peerID, code)
				} else {
					err = session.ConfirmIdentityDevice(ksPath, peerCard.Record, code)
				}
				if errors.Is(err, keystore.ErrConfirmCode) {
					wrong = true
					continue
				}
				if err != nil {
					client.Dbg("indoor sync: confirm: %v", err)
					break
				}
				confirmed = true
				break
			}
		}
		mine := indoorResult{Confirmed: confirmed, OtherNetwork: confirmed && !inNet}
		if confirmed {
			if inNet {
				mine.Siblings, _, _ = session.SiblingSyncEntries()
			}
			rec := session.OwnBoundRecord()
			mine.Record = &rec
		}
		var theirs indoorResult
		if err := exchangeJSON(c, "result", mine, &theirs); err != nil {
			return false, err
		}
		if peerSealed != "" && theirs.Confirmed {
			takeConfirmation(session, ksPath, theirs)
		}
		switch {
		case confirmed:
			out.Result, out.OtherNetwork = IndoorConfirmedPeer, !inNet
		case peerSealed != "" && theirs.Confirmed:
			out.Result, out.OtherNetwork = IndoorConfirmedHere, theirs.OtherNetwork
		case peerSealed != "" || sealed != "":
			out.Result = IndoorNotConfirmed
		case me.PeerConfirmed && !me.PeerValid:
			out.Result = IndoorPeerWaits
		case them.PeerConfirmed && !them.PeerValid:
			out.Result = IndoorSelfWaits
		case me.SelfIdentityValid && them.SelfIdentityValid && !peerInNet:
			out.Result = IndoorOtherNetwork
		case !me.SelfValid && !them.SelfValid:
			return false, ErrIndoorBothToConfirm
		default:
			return false, ErrIndoorApart
		}
		return false, nil
	}
}

// takeConfirmation takes, on the device just confirmed in an indoor
// sync, the confirmer's sibling list and its record for the identity,
// and saves.
func takeConfirmation(session *keystore.UnlockedSlot, ksPath string, r indoorResult) {
	if err := session.JoinIndoorNetwork(ksPath, r.Siblings); err != nil {
		client.Dbg("indoor sync: network: %v", err)
	}
	if r.Record != nil && len(r.Record.DeviceID) > 0 {
		session.Identity.AppendKnownDevice(*r.Record)
		TakeFromSibling(session, *r.Record, nil)
	}
	if err := session.SaveSlot(ksPath); err != nil {
		client.Dbg("indoor sync: save: %v", err)
	}
}

// RunIndoorSync runs one LAN sync window (indoor.RunSync) of session's
// identity with another device hosting it. On a real identity it first
// checks netPassword against this device's network key and signs the
// siblings not signed yet (p.OnSigned, with their names); then, past the
// gate (indoorGate), two valid devices exchange the address book, this
// device's record, the known devices and the sibling entries, merge the
// peer's sibling entries (p.OnBacks, with the silent siblings it brought
// back), contacts (mirrored in duress, shaped by cfg) and devices, and
// save; with a device to confirm the gate confirms it with its code
// instead. In the decoy session no password is checked, there is no
// gate and nothing is signed.
func RunIndoorSync(ctx context.Context, session *keystore.UnlockedSlot, ksPath string, cfg config.Config, netPassword string, p IndoorPrompts) (IndoorOutcome, error) {
	ks := session.Identity
	var gate indoor.Gate
	var outcome IndoorOutcome
	if !ks.IsDuress {
		if err := session.CheckNetPassword(netPassword); err != nil {
			return outcome, err
		}
		if labels := SignSiblings(session, ksPath, netPassword); len(labels) > 0 && p.OnSigned != nil {
			p.OnSigned(labels)
		}
		gate = indoorGate(session, ksPath, netPassword, p, &outcome)
	}
	myPayload := indoor.SyncPayload{
		Contacts:     ks.SiblingContactsSnapshot(),
		Device:       session.OwnBoundRecord(),
		KnownDevices: ks.KnownDevicesSnapshot(),
		News:         ks.OwnNews(),
	}
	siblings, _, err := session.SiblingSyncEntries()
	if err != nil {
		return outcome, err
	}
	myPayload.Siblings = siblings
	round := BuildTombstoneRound(session, ksPath)
	root, err := ks.OpenRoot("indoor sync proof")
	if err != nil {
		return outcome, err
	}
	peer, full, err := runSync(ctx, root, myPayload, round, gate, nil)
	if err != nil || !full {
		return outcome, err
	}
	outcome.Result = IndoorSynced
	if !ks.IsDuress && len(peer.Siblings) > 0 {
		_, backs, err := session.ReceiveSiblingEntries(ksPath, peer.Siblings, peer.Siblings[0].DeviceID)
		if err != nil {
			return outcome, err
		}
		if p.OnBacks != nil {
			p.OnBacks(backs)
		}
	}
	if ks.IsDuress {
		if _, _, _, err := session.AddPlainContacts(peer.Contacts); err != nil {
			return outcome, err
		}
	} else {
		added, _, _, duressIdx, duressKi, duressPlain, err := session.AddMirroredContacts(peer.Contacts, func(existingFirstNames map[string]bool) keystore.Contact {
			return DecoyContact(cfg, existingFirstNames)
		})
		if err != nil {
			return outcome, err
		}
		if added > 0 {
			takeIndoorDevices(session, peer)
			return outcome, session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
		}
	}
	takeIndoorDevices(session, peer)
	return outcome, session.SaveSlot(ksPath)
}

// takeIndoorDevices takes from peer, the payload of an indoor sync, its
// record, its known devices and, from a sibling valid in the network,
// its certificates and news, then signs the identity confirmations due
// to the code (EndorseCodeConfirmed).
func takeIndoorDevices(session *keystore.UnlockedSlot, peer indoor.SyncPayload) {
	ks := session.Identity
	ks.MergeKnownDevices([]keystore.DeviceRecord{peer.Device}, session.BindingCheck())
	TakeFromSibling(session, peer.Device, peer.News)
	ks.MergeKnownDevices(peer.KnownDevices, session.BindingCheck())
	_, _ = session.EndorseCodeConfirmed("")
}

// TakeFromSibling takes from rec, a sibling's record of itself, and news,
// the items of the identity's own graph it sent, what this device takes
// only from a sibling valid in the network: the certificates of the
// identity it carries and the news, never a confirmation of its device
// (that comes only from its code, EndorseCodeConfirmed).
func TakeFromSibling(session *keystore.UnlockedSlot, rec keystore.DeviceRecord, news *keymodel.News) {
	if session.SiblingStates()[string(rec.DeviceID)] != keystore.SiblingValid {
		return
	}
	session.Identity.MergeSiblingCerts(rec)
	if news != nil {
		session.Identity.ApplyOwnNews(*news)
	}
}

// IndoorOutcomeLine is the Console line reporting how an indoor sync
// ended; sync and confirm name the indoor sync and the confirmation of
// a device as the interface shows them.
func IndoorOutcomeLine(o IndoorOutcome, sync, confirm string) string {
	switch o.Result {
	case IndoorConfirmedPeer:
		if o.OtherNetwork {
			return i18n.T("devices.indoor_confirmed_peer_other", o.Label)
		}
		return i18n.T("devices.indoor_confirmed_peer", o.Label)
	case IndoorConfirmedHere:
		if o.OtherNetwork {
			return i18n.T("devices.indoor_confirmed_here_other")
		}
		return i18n.T("devices.indoor_confirmed_here")
	case IndoorNotConfirmed:
		return i18n.T("devices.indoor_not_confirmed", sync)
	case IndoorPeerWaits:
		return i18n.T("devices.indoor_peer_waits", o.Label, sync, confirm)
	case IndoorSelfWaits:
		return i18n.T("devices.indoor_self_waits", sync)
	case IndoorOtherNetwork:
		return i18n.T("devices.indoor_other_network", o.Label)
	}
	return i18n.T("tui.indoor_sync_done")
}

// IndoorErrorLine is the Console line of an indoor sync that failed;
// sync names the indoor sync as the interface shows it.
func IndoorErrorLine(err error, sync string) string {
	switch {
	case errors.Is(err, ErrIndoorBothToConfirm):
		return i18n.T("devices.indoor_both_to_confirm", sync)
	case errors.Is(err, ErrIndoorApart):
		return i18n.T("devices.indoor_apart", sync)
	}
	return i18n.T("tui.indoor_sync_failed", err)
}
