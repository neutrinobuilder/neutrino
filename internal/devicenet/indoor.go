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

	"neutrino/internal/config"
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

// RunIndoorSync runs one LAN sync window (indoor.RunSync) of session's
// identity with another device hosting it: on a real identity it first
// checks netPassword against this device's network key and signs the
// siblings not signed yet (onSigned, with their names), sends the
// address book, this device's record, the known and nuked devices and
// the sibling entries, then endorses the peer's sibling entries
// (onEndorsed, with the silent siblings it brought back), merges its contacts (mirrored in duress, shaped by cfg)
// and devices, and saves. In the decoy session no password is checked
// and nothing is endorsed.
func RunIndoorSync(ctx context.Context, session *keystore.UnlockedSlot, ksPath string, cfg config.Config, netPassword string, onSigned func(labels []string), onEndorsed func(backs [][]byte)) error {
	ks := session.Identity
	if !ks.IsDuress {
		if err := session.CheckNetPassword(netPassword); err != nil {
			return err
		}
		if labels := SignSiblings(session, ksPath, netPassword); len(labels) > 0 && onSigned != nil {
			onSigned(labels)
		}
	}
	myPayload := indoor.SyncPayload{
		Contacts:     ks.SiblingContactsSnapshot(),
		Device:       ks.OwnDeviceRecord(),
		KnownDevices: ks.KnownDevicesSnapshot(),
		News:         ks.OwnNews(),
	}
	siblings, _, err := session.SiblingSyncEntries()
	if err != nil {
		return err
	}
	myPayload.Siblings = siblings
	round := BuildTombstoneRound(session, ksPath)
	root, err := ks.ModelRoot()
	if err != nil {
		return err
	}
	peer, err := indoor.RunSync(ctx, root, myPayload, round, nil)
	if err != nil {
		return err
	}
	if !ks.IsDuress {
		backs, err := session.EndorseSibling(ksPath, netPassword, peer.Siblings)
		if err != nil {
			return err
		}
		if onEndorsed != nil {
			onEndorsed(backs)
		}
	}
	if ks.IsDuress {
		if _, _, _, err := session.AddPlainContacts(peer.Contacts); err != nil {
			return err
		}
	} else {
		added, _, _, duressIdx, duressKi, duressPlain, err := session.AddMirroredContacts(peer.Contacts, func(existingFirstNames map[string]bool) keystore.Contact {
			return DecoyContact(cfg, existingFirstNames)
		})
		if err != nil {
			return err
		}
		if added > 0 {
			ks.AppendKnownDevice(peer.Device)
			TakeFromSibling(session, peer.Device, peer.News)
			ks.MergeKnownDevices(peer.KnownDevices)
			return session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
		}
	}
	ks.AppendKnownDevice(peer.Device)
	TakeFromSibling(session, peer.Device, peer.News)
	ks.MergeKnownDevices(peer.KnownDevices)
	return session.SaveSlot(ksPath)
}

// TakeFromSibling takes from rec, a sibling's record of itself, and news,
// the items of the identity's own graph it sent, what this device takes
// only from a sibling valid in the network: the endorsement of its device
// of the identity (AdmitIfValid) and the news.
func TakeFromSibling(session *keystore.UnlockedSlot, rec keystore.DeviceRecord, news *keymodel.News) {
	if session.SiblingStates()[string(rec.DeviceID)] != keystore.SiblingValid {
		return
	}
	session.Identity.AdmitSiblingDevice(rec)
	if news != nil {
		session.Identity.ApplyOwnNews(*news)
	}
}
