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
	"neutrino/internal/keymodel"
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
	// Entry is the device's entry when it left: it stays in the network
	// graph as a member that left, still counted for the threshold.
	Entry *SiblingEntry `json:"entry,omitempty"`
}

func (d DeviceSection) devchanSelf() devchan.Self {
	k, err := d.fileDevice()
	if err != nil {
		return devchan.Self{DeviceID: d.DeviceID}
	}
	return devchanSelfOf(d.DeviceID, k)
}

// devchanSelfOf is the device-channel identity of file device key k.
func devchanSelfOf(deviceID []byte, k *keymodel.DeviceKey) devchan.Self {
	return devchan.Self{DeviceID: deviceID, Priv: k.Signer().Ed25519(), MLDSASeed: k.Signer().Seed()[32:]}
}

// DevchanSelf returns this device's identity on the device channel.
func (d DeviceSection) DevchanSelf() devchan.Self { return d.devchanSelf() }

// PeerOf is the device-channel identity of sibling entry s.
func PeerOf(s SiblingEntry) devchan.Peer {
	return devchan.Peer{DeviceID: s.DeviceID, Pub: ed25519.PublicKey(s.Device.Sign.Ed), MLDSAPub: s.Device.Sign.MLDSA}
}

func (d DeviceSection) siblingPeer(id []byte) (devchan.Peer, bool) {
	if bytes.Equal(id, d.DeviceID) {
		dev, ok := d.DevicePub()
		if !ok {
			return devchan.Peer{}, false
		}
		return devchan.Peer{DeviceID: d.DeviceID, Pub: ed25519.PublicKey(dev.Sign.Ed), MLDSAPub: dev.Sign.MLDSA}, true
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return PeerOf(s), true
		}
	}
	return devchan.Peer{}, false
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

// ForgetDetachedDevices removes from the open identity's KnownDevices
// every device detached from the network, except one that left on its
// own (it stays in the identities it shares), then saves the slot if
// anything changed.
func (u *UnlockedSlot) ForgetDetachedDevices(path string) error {
	d, ok := u.Devices()
	if !ok || len(d.Detached) == 0 {
		return nil
	}
	changed := false
	for _, rec := range u.Identity.KnownDevicesSnapshot() {
		if d.isDetached(rec.DeviceID) && !d.leftItself(rec.DeviceID) && u.Identity.ForgetKnownDevice(rec.DeviceID) {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return u.SaveSlot(path)
}
