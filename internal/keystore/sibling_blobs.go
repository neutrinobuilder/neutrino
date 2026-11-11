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
	"errors"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
)

// StoredBlob is an identity update (real or empty) this device holds:
// emitted by it or received from a sibling. Received is when it was
// stored here; Acks the siblings that acknowledged it to this device;
// Marks the opaque marks of this file's real identities that already
// tried to open it (blobMark).
type StoredBlob struct {
	Blob     devchan.Blob `json:"blob"`
	Received time.Time    `json:"received"`
	Acks     [][]byte     `json:"acks,omitempty"`
	Marks    [][]byte     `json:"marks,omitempty"`
}

// DetachedEntry is a device removed from the network. Proof, when set,
// is the signed detach or remote nuke that removed it, relayed to every
// sibling so a device that never saw the removal applies it too.
type DetachedEntry struct {
	DeviceID []byte    `json:"device_id"`
	Proof    *NetProof `json:"proof,omitempty"`
}

func (d DeviceSection) devchanSelf() devchan.Self {
	return devchan.Self{DeviceID: d.DeviceID, Priv: d.DevicePrivKey(), MLDSASeed: d.DeviceMLDSAKey}
}

func (d DeviceSection) siblingPeer(id []byte) (devchan.Peer, bool) {
	if bytes.Equal(id, d.DeviceID) {
		return devchan.Peer{DeviceID: d.DeviceID, Pub: d.DevicePubKey(), MLDSAPub: d.ownMLDSAPub()}, true
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return devchan.Peer{DeviceID: s.DeviceID, Pub: ed25519.PublicKey(s.DevicePub), MLDSAPub: s.DeviceMLDSAPub}, true
		}
	}
	return devchan.Peer{}, false
}

func (d DeviceSection) ownMLDSAPub() []byte {
	e, err := ownSiblingEntry(d, nil, time.Now())
	if err != nil {
		return nil
	}
	return e.DeviceMLDSAPub
}

// withDevices runs fn on the devices section under the container lock
// and saves it if fn reports a change.
func (u *UnlockedSlot) withDevices(path string, fn func(d *DeviceSection) (bool, error)) error {
	if u.DevicesKey == nil {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return errSlotObliterated
	}
	d, size, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return err
	}
	changed, err := fn(&d)
	if err != nil || !changed {
		return err
	}
	sec, _, err := sealDevicesSection(u.DevicesKey, d, size)
	if err != nil {
		return err
	}
	u.Container.Devices = sec
	return WriteSlotContainer(path, u.Container)
}

// ApplyAlertRevocations marks as nuked, on the open identity, the
// identity device key of every alert target or detached device that
// also hosts it (KnownDevices, matched by DeviceID), removes the
// detached ones from KnownDevices, then saves the slot if anything
// changed. The contacts then receive that device's SiblingRevocations from
// the contact probe cycle, with acknowledgement and retry. added
// counts the device keys newly marked.
func (u *UnlockedSlot) ApplyAlertRevocations(path string) (added int, err error) {
	d, ok := u.Devices()
	if !ok || (len(d.Alerts) == 0 && len(d.Detached) == 0) {
		return 0, nil
	}
	changed := false
	for _, rec := range u.Identity.KnownDevicesSnapshot() {
		for _, a := range d.Alerts {
			if bytes.Equal(a.TargetID, rec.DeviceID) && u.Identity.MarkDeviceNuked(rec.DevicePub) {
				added++
				break
			}
		}
		if d.isDetached(rec.DeviceID) {
			if u.Identity.MarkDeviceNuked(rec.DevicePub) {
				added++
			}
			u.Identity.ForgetKnownDevice(rec.DeviceID)
			changed = true
		}
	}
	if added == 0 && !changed {
		return 0, nil
	}
	return added, u.SaveSlot(path)
}

// ClearIntroduction drops id from the siblings this device still has to
// introduce itself to.
func (u *UnlockedSlot) ClearIntroduction(path string, id []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		out := d.Introduce[:0]
		changed := false
		for _, x := range d.Introduce {
			if bytes.Equal(x, id) {
				changed = true
				continue
			}
			out = append(out, x)
		}
		d.Introduce = out
		return changed, nil
	})
}
