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

package keystore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// In an indoor sync both sides first prove their file device key over
// the session. Two devices of the same network, valid in it and in the
// identity, then exchange everything; otherwise the device still to
// confirm sends only its card (its sibling entry and its record for the
// identity) and the valid device asks for the code shown on its screen.
// A device of this network, the same code as /dev-confirm, is confirmed
// in the network and in the identities the two devices share; a device
// of another network only in the identity: networks never merge.

// IndoorHello is what each side of an indoor sync sends first: its file
// device key and its signature over the session's transcript.
type IndoorHello struct {
	Device keymodel.DevicePub `json:"device"`
	Proof  keymodel.HybridSig `json:"proof"`
}

// IndoorCard is what a device still to confirm sends in an indoor sync:
// its sibling entry and its record for the identity.
type IndoorCard struct {
	Entry  SiblingEntry `json:"entry"`
	Record DeviceRecord `json:"record"`
}

// IndoorPeer is what this device knows of the other side of an indoor
// sync once its hello is checked.
type IndoorPeer struct {
	// ID is its DeviceID in the sibling network, nil if unknown here.
	ID []byte
	// Label is its name, "" if unknown.
	Label string
	// Valid: valid here in the network and in the open identity.
	Valid bool
	// InNetwork: a member of this device's network, in any state.
	InNetwork bool
	// CodeConfirmed: confirmed with its code on this device, still
	// waiting for the confirmations of the others.
	CodeConfirmed bool
}

// IndoorHello signs the transcript of an indoor sync session with this
// device's file device key, in its role.
func (u *UnlockedSlot) IndoorHello(initiator bool, transcript []byte) (IndoorHello, error) {
	d, ok := u.Devices()
	if !ok {
		return IndoorHello{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	k, err := d.fileDevice()
	if err != nil {
		return IndoorHello{}, err
	}
	return IndoorHello{Device: k.Public(), Proof: k.Sign(keymodel.IndoorDeviceProofMsg(initiator, transcript))}, nil
}

// CheckIndoorHello checks h, the hello of the peer in role peerInitiator,
// against the session's transcript and returns what this device knows of
// the peer; an error when the proof does not hold.
func (u *UnlockedSlot) CheckIndoorHello(h IndoorHello, peerInitiator bool, transcript []byte) (IndoorPeer, error) {
	if !h.Device.Valid() || !h.Device.Verify(keymodel.IndoorDeviceProofMsg(peerInitiator, transcript), h.Proof) {
		return IndoorPeer{}, errors.New(i18n.T("keystore.err_indoor_device_proof"))
	}
	d, ok := u.Devices()
	if !ok {
		return IndoorPeer{}, nil
	}
	var peer IndoorPeer
	for _, s := range d.Siblings {
		if s.Device.ID() == h.Device.ID() {
			peer.ID, peer.Label = append([]byte(nil), s.DeviceID...), s.Label
			break
		}
	}
	if peer.ID == nil {
		return peer, nil
	}
	peer.InNetwork = true
	peer.CodeConfirmed = hasID(d.CodeConfirmed, peer.ID)
	now := time.Now()
	st, _ := d.network(now).State(h.Device.ID(), now.UTC().Unix())
	if st != keymodel.Valid && st != keymodel.Contested {
		return peer, nil
	}
	ist, ok := u.Identity.SiblingIdentityState(peer.ID)
	peer.Valid = ok && (ist == keymodel.Valid || ist == keymodel.Contested)
	return peer, nil
}

// NetworkSelfValid reports whether this device is valid in its network.
func (u *UnlockedSlot) NetworkSelfValid() bool {
	d, ok := u.Devices()
	if !ok {
		return false
	}
	now := time.Now()
	st, _ := d.network(now).State(d.MemberID(), now.UTC().Unix())
	return st == keymodel.Valid || st == keymodel.Contested
}

// IndoorSelfValid reports whether this device is valid in the network
// and in the open identity.
func (u *UnlockedSlot) IndoorSelfValid() bool {
	return u.NetworkSelfValid() && u.IndoorIdentityValid()
}

// IndoorIdentityValid reports whether this device is valid in the open
// identity, whatever its network.
func (u *UnlockedSlot) IndoorIdentityValid() bool {
	mine := u.Identity.OwnSummaryNow().Mine
	return mine == keymodel.Valid || mine == keymodel.Contested
}

// IndoorCard returns this device's card for the open identity.
func (u *UnlockedSlot) IndoorCard() (IndoorCard, error) {
	entries, _, err := u.SiblingSyncEntries()
	if err != nil {
		return IndoorCard{}, err
	}
	if len(entries) == 0 {
		return IndoorCard{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return IndoorCard{Entry: entries[0], Record: u.OwnBoundRecord()}, nil
}

// TakeIndoorCard takes card, sent by the peer whose hello is h, as the
// card of a device to confirm, and returns the peer's DeviceID, the
// challenge sealed to its file device key, whose code the peer shows,
// and whether it is confirmed in the network. A card of this network (a
// sibling, or an entry a member endorsed) joins the sibling list, its
// record the identity's known devices; any other card is of a device of
// another network, to confirm in the identity only: its record joins the
// known devices, the sibling list stays as it is. Refused when the card
// is not of the device that proved itself in the session, or this
// device is not valid where the confirmation counts.
func (u *UnlockedSlot) TakeIndoorCard(path string, h IndoorHello, card IndoorCard) ([]byte, string, bool, error) {
	in, rec := card.Entry, card.Record
	if in.Device.ID() != h.Device.ID() || len(in.DeviceID) == 0 || !bytes.Equal(rec.DeviceID, in.DeviceID) || rec.ModelDevice == nil {
		return nil, "", false, errors.New(i18n.T("keystore.err_indoor_card"))
	}
	d, ok := u.Devices()
	if !ok {
		return nil, "", false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	_, sibling := d.siblingIndex(in.DeviceID)
	inNet := sibling || d.endorsedByKnown(d.network(time.Now()), in)
	if !inNet {
		if !u.IndoorIdentityValid() {
			return nil, "", false, errors.New(i18n.T("keystore.err_confirm_not_member"))
		}
		u.Identity.AppendKnownDevice(rec)
		if err := u.SaveSlot(path); err != nil {
			return nil, "", false, err
		}
		c, sealed, err := keymodel.NewChallenge(in.Device, time.Now().UTC().Unix())
		if err != nil {
			return nil, "", false, err
		}
		u.keepChallenge(identityKey(in.DeviceID), c)
		return append([]byte(nil), in.DeviceID...), sealed, false, nil
	}
	if !u.IndoorSelfValid() {
		return nil, "", false, errors.New(i18n.T("keystore.err_confirm_not_member"))
	}
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if _, ok := d.siblingIndex(in.DeviceID); ok {
			return false, nil
		}
		_, _, changed := d.mergeSiblingEntries([]SiblingEntry{in}, false, in.DeviceID)
		if _, ok := d.siblingIndex(in.DeviceID); !ok {
			return false, errors.New(i18n.T("keystore.err_indoor_card"))
		}
		return changed, nil
	})
	if err != nil {
		return nil, "", false, err
	}
	u.Identity.MergeSiblingCerts(rec)
	u.Identity.AppendKnownDevice(rec)
	if err := u.SaveSlot(path); err != nil {
		return nil, "", false, err
	}
	sealed, err := u.startChallenge(in.DeviceID, true)
	if err != nil {
		return nil, "", false, err
	}
	return append([]byte(nil), in.DeviceID...), sealed, true, nil
}

// CardInNetwork reports whether card is of a device of this network: a
// sibling, or an entry one of its members endorsed.
func (u *UnlockedSlot) CardInNetwork(card IndoorCard) bool {
	d, ok := u.Devices()
	if !ok {
		return false
	}
	if _, ok := d.siblingIndex(card.Entry.DeviceID); ok {
		return true
	}
	return d.endorsedByKnown(d.network(time.Now()), card.Entry)
}

// CardIdentityValid reports whether the device of card is valid in the
// open identity.
func (u *UnlockedSlot) CardIdentityValid(card IndoorCard) bool {
	st, ok := u.Identity.SiblingIdentityState(card.Entry.DeviceID)
	return ok && (st == keymodel.Valid || st == keymodel.Contested)
}

// identityKey is the key of the challenge that confirms a device of
// another network in the open identity.
func identityKey(id []byte) string { return "identity:" + hex.EncodeToString(id) }

// ConfirmIdentityDevice checks code against the challenge sent to the
// device of another network whose record for the open identity is rec
// (TakeIndoorCard) and, if it matches, signs the confirmation of its
// device in the open identity only, and saves. Errors as ConfirmSibling.
func (u *UnlockedSlot) ConfirmIdentityDevice(path string, rec DeviceRecord, code string) error {
	if _, err := u.checkChallenge(identityKey(rec.DeviceID), code); err != nil {
		return err
	}
	u.Identity.EndorseDeviceRecord(rec)
	return u.SaveSlot(path)
}

// JoinIndoorNetwork takes entries, the sibling list of the device that
// just confirmed this one with its code in an indoor sync (its own entry
// first): a device with no siblings yet takes the network's order from
// it, then merges the list, and saves.
func (u *UnlockedSlot) JoinIndoorNetwork(path string, entries []SiblingEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		d.adoptOrder(entries, false)
		_, _, changed := d.mergeSiblingEntries(entries, false, entries[0].DeviceID)
		return changed, nil
	})
}
