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
	"slices"
	"time"

	"neutrino/internal/keymodel"
)

// Every device binds its record for each identity it hosts to its file
// device, both ways: its device key for the identity signs the DeviceID
// of the file device, and the file device key signs the device key. A
// sibling relays records as they are; whoever holds the root could
// certify a device key of its own, but cannot bind it to another
// device's file device. A record is checked against the file device key
// of its sibling entry and the device key's certificate in the own
// graph, so only the records of siblings are checkable; the others are
// information only, never confirmed by a code.

// DeviceBinding is the binding of a device record to its file device.
type DeviceBinding struct {
	// Root is the ID of the identity root it was signed under.
	Root keymodel.KeyID `json:"root"`
	// Ts is when it was signed: of two valid copies the later wins.
	Ts int64 `json:"ts"`
	// FileSig is the device key's signature over the file device's
	// DeviceID (keymodel.DeviceBindingFileMsg).
	FileSig keymodel.HybridSig `json:"file_sig"`
	// DeviceSig is the file device key's signature over the device key
	// (keymodel.DeviceBindingDeviceMsg).
	DeviceSig keymodel.HybridSig `json:"device_sig"`
}

// signBinding binds the device key dev for the identity of root to the
// file device file, whose DeviceID is fileDeviceID, at ts.
func signBinding(dev, file *keymodel.DeviceKey, root keymodel.KeyID, fileDeviceID []byte, ts int64) *DeviceBinding {
	pub := dev.Public()
	return &DeviceBinding{
		Root:      root,
		Ts:        ts,
		FileSig:   dev.Sign(keymodel.DeviceBindingFileMsg(root, fileDeviceID, ts)),
		DeviceSig: file.Sign(keymodel.DeviceBindingDeviceMsg(root, pub.ID(), ts)),
	}
}

// bindingHolds reports whether rec's binding ties its device key to the
// file device whose key is file, under one of roots, signed no further
// than keymodel.ClockWindow ahead of now.
func bindingHolds(rec DeviceRecord, roots []keymodel.KeyID, file keymodel.DevicePub, now int64) bool {
	b := rec.Binding
	if b == nil || rec.ModelDevice == nil || !slices.Contains(roots, b.Root) || b.Ts-now > keymodel.ClockWindow {
		return false
	}
	return rec.ModelDevice.Verify(keymodel.DeviceBindingFileMsg(b.Root, rec.DeviceID, b.Ts), b.FileSig) &&
		file.Verify(keymodel.DeviceBindingDeviceMsg(b.Root, rec.ModelDevice.ID(), b.Ts), b.DeviceSig)
}

// BindingCheck checks device records against the siblings known when it
// was made: their file device keys, the identity's roots (the one
// replaced too, during a root substitution) and the clock.
type BindingCheck struct {
	siblings map[string]keymodel.DevicePub
	roots    []keymodel.KeyID
	now      int64
}

// BindingCheck returns the check of device records for the open
// identity, as things stand now.
func (u *UnlockedSlot) BindingCheck() *BindingCheck {
	bc := &BindingCheck{siblings: map[string]keymodel.DevicePub{}, now: time.Now().UTC().Unix()}
	if d, ok := u.Devices(); ok {
		for _, s := range d.Siblings {
			bc.siblings[string(s.DeviceID)] = s.Device
		}
	}
	p := u.Identity.pubs()
	if p.root != nil {
		bc.roots = append(bc.roots, p.root.ID())
	}
	if p.old != nil {
		bc.roots = append(bc.roots, p.old.ID())
	}
	return bc
}

// holds reports whether rec is the record of a sibling whose device key
// is certified in g and bound to the sibling's file device.
func (bc *BindingCheck) holds(rec DeviceRecord, g *keymodel.Graph) bool {
	if bc == nil || g == nil || rec.ModelDevice == nil {
		return false
	}
	file, ok := bc.siblings[string(rec.DeviceID)]
	if !ok {
		return false
	}
	if _, ok := g.Device(rec.ModelDevice.ID()); !ok {
		return false
	}
	return bindingHolds(rec, bc.roots, file, bc.now)
}

// OwnBoundRecord returns this device's record for the open identity with
// its binding: the one held when still valid for the current root and
// file device key, otherwise a new one, kept on the identity.
func (u *UnlockedSlot) OwnBoundRecord() DeviceRecord {
	rec := u.Identity.OwnDeviceRecord()
	d, ok := u.Devices()
	if !ok || rec.ModelDevice == nil || !bytes.Equal(rec.DeviceID, d.DeviceID) {
		return rec
	}
	filePub, ok := d.DevicePub()
	if !ok {
		return rec
	}
	root, err := u.Identity.RootPub()
	if err != nil {
		return rec
	}
	rid, now := root.ID(), time.Now().UTC().Unix()
	u.Identity.mu.Lock()
	rec.Binding = u.Identity.OwnBinding
	u.Identity.mu.Unlock()
	if bindingHolds(rec, []keymodel.KeyID{rid}, filePub, now) {
		return rec
	}
	dev, err := u.Identity.ModelDevice()
	if err != nil {
		rec.Binding = nil
		return rec
	}
	file, err := d.fileDevice()
	if err != nil {
		rec.Binding = nil
		return rec
	}
	rec.Binding = signBinding(dev, file, rid, rec.DeviceID, now)
	u.Identity.mu.Lock()
	u.Identity.OwnBinding = rec.Binding
	u.Identity.mu.Unlock()
	return rec
}

// mergeRecordLocked takes rec, a device record received from a sibling,
// into the known devices: a new device is added; a known one is
// replaced by a record bound to its file device (bc), by a later bound
// one, or, when neither is bound, by one with the same device key. A
// record with no valid binding never replaces a bound one or changes a
// device key, and a device key revoked for this device never comes
// back. Reports whether rec was new and whether anything changed.
func (ks *Keystore) mergeRecordLocked(rec DeviceRecord, bc *BindingCheck) (isNew, changed bool) {
	if bytes.Equal(rec.DeviceID, ks.DeviceID) || ks.revokedOwnDeviceLocked(rec) {
		return false, false
	}
	rec.ModelCerts = nil
	rec.ModelValid = nil
	for i, d := range ks.KnownDevices {
		if !bytes.Equal(d.DeviceID, rec.DeviceID) {
			continue
		}
		in, ex := bc.holds(rec, ks.ModelGraph), bc.holds(d, ks.ModelGraph)
		switch {
		case in && ex && rec.Binding.Ts <= d.Binding.Ts:
			return false, false
		case in:
		case ex:
			return false, false
		case rec.ModelDevice == nil:
			rec.ModelDevice, rec.Binding = d.ModelDevice, d.Binding
		case d.ModelDevice != nil && rec.ModelDevice.ID() != d.ModelDevice.ID():
			return false, false
		}
		ks.KnownDevices[i] = rec
		return false, true
	}
	ks.KnownDevices = append(ks.KnownDevices, rec)
	return true, true
}

// MergeKnownDevices takes each of incoming, device records received
// from a sibling (its own and those it knows), with mergeRecordLocked,
// so knowledge of a sibling spreads transitively. Returns how many were
// new.
func (ks *Keystore) MergeKnownDevices(incoming []DeviceRecord, bc *BindingCheck) (added int) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, rec := range incoming {
		if isNew, _ := ks.mergeRecordLocked(rec, bc); isNew {
			added++
		}
	}
	return added
}
