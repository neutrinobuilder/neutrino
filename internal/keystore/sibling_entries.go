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
	"crypto/ed25519"
	"time"
)

// signAll endorses, with signer (this device's network key), every
// sibling whose data does not carry this device's endorsement yet, and
// queues each one it signed for delivery to every sibling. Returns
// their names.
func (d *DeviceSection) signAll(signer NetSigner) ([]string, error) {
	var signed []string
	for i := range d.Siblings {
		s := &d.Siblings[i]
		mine := false
		for _, en := range s.Endorsements {
			if bytes.Equal(en.SignerID, d.DeviceID) && en.Invite == nil {
				mine = true
				break
			}
		}
		if mine {
			continue
		}
		en, err := endorse(signer, d.DeviceID, *s)
		if err != nil {
			return nil, err
		}
		s.Endorsements = append(s.Endorsements, en)
		d.queueEntry(s.DeviceID)
		signed = append(signed, s.Label)
	}
	return signed, nil
}

// SignSiblings endorses, with this device's network key opened with
// password, every sibling not yet endorsed by this device, and queues
// their data for delivery. Called whenever the user enters the device
// network password, for whatever reason. Returns the names of the
// devices signed; nil for a duress session.
func (u *UnlockedSlot) SignSiblings(path, password string) ([]string, error) {
	if u.DevicesKey == nil {
		return nil, nil
	}
	var signed []string
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		signed, err = d.signAll(signer)
		return len(signed) > 0, err
	})
	return signed, err
}

// EntriesFor returns the device data queued for sibling to, as sent:
// without the local admission time and without a sign of life (heartbeats
// carry those). nil for a duress session.
func (u *UnlockedSlot) EntriesFor(to []byte) ([]SiblingEntry, error) {
	if u.DevicesKey == nil {
		return nil, nil
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	d, _, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return nil, err
	}
	var out []SiblingEntry
	for _, x := range d.EntryOutbox {
		if !bytes.Equal(x.To, to) {
			continue
		}
		var e SiblingEntry
		if bytes.Equal(x.About, d.DeviceID) {
			_, _, duress, err := u.openDuressContentLocked()
			if err != nil {
				return nil, err
			}
			if e, err = ownSiblingEntry(d, duress.NetworkIdentityPrivKey().Public().(ed25519.PublicKey), time.Now().UTC()); err != nil {
				return nil, err
			}
		} else if i, ok := d.siblingIndex(x.About); ok {
			e = d.Siblings[i]
		} else {
			continue
		}
		e.LastSeen, e.LastSeenSig, e.Admitted = time.Time{}, nil, time.Time{}
		out = append(out, e)
	}
	return out, nil
}

// AckEntry drops the delivery of the data of device about to sibling to,
// acknowledged by it.
func (u *UnlockedSlot) AckEntry(path string, to, about []byte) error {
	if u.DevicesKey == nil {
		return nil
	}
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		out := d.EntryOutbox[:0]
		changed := false
		for _, x := range d.EntryOutbox {
			if bytes.Equal(x.To, to) && bytes.Equal(x.About, about) {
				changed = true
				continue
			}
			out = append(out, x)
		}
		d.EntryOutbox = out
		return changed, nil
	})
}

// SilentSince is the start of the sibling's current silence: its latest
// sign of life, or its admission on this device if it never gave one.
func (s SiblingEntry) SilentSince() time.Time {
	if s.LastSeen.IsZero() {
		return s.Admitted
	}
	return s.LastSeen
}
