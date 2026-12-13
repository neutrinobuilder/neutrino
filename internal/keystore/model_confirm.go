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

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// ContactDevice is a device of a contact's identity still to confirm.
type ContactDevice struct {
	ID          keymodel.KeyID
	Fingerprint string
}

// OwnFingerprint is the fingerprint of this device for the identity, the
// one a contact compares out of band to confirm it.
func (ks *Keystore) OwnFingerprint() string {
	me, err := ks.ModelDevice()
	if err != nil {
		return ""
	}
	return keymodel.Fingerprint(me.Public())
}

// ContactDevicesToConfirm returns the devices of contact pub's identity
// still to confirm.
func (ks *Keystore) ContactDevicesToConfirm(pub []byte) []ContactDevice {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	i := ks.findContactIdxByPubLocked(pub)
	if i < 0 || ks.Contacts[i].ModelGraph == nil {
		return nil
	}
	g := ks.Contacts[i].ModelGraph
	now := time.Now().UTC().Unix()
	var out []ContactDevice
	for _, id := range g.Devices() {
		if st, _ := g.State(id, now); st == keymodel.ToConfirm {
			p, _ := g.Device(id)
			out = append(out, ContactDevice{ID: id, Fingerprint: keymodel.Fingerprint(p)})
		}
	}
	return out
}

// ConfirmContactDevice confirms device id of contact pub's identity
// after the out-of-band verification of its fingerprint.
func (ks *Keystore) ConfirmContactDevice(pub []byte, id keymodel.KeyID) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	i := ks.findContactIdxByPubLocked(pub)
	if i < 0 || ks.Contacts[i].ModelGraph == nil {
		return errors.New(i18n.T("android.err_contact_not_found"))
	}
	g := ks.Contacts[i].ModelGraph.Clone()
	if g == nil {
		return errors.New(i18n.T("android.err_contact_not_found"))
	}
	if err := g.ConfirmOutOfBand(id); err != nil {
		return err
	}
	ks.Contacts[i].ModelGraph = g
	return nil
}

// RestoreAskReady reports whether the questions on the state of the
// identity's devices are due: this device was restored with no other
// device left (ModelRestoreAsk) and a contact has answered with what it
// knows of the identity, or there is no contact to wait for.
func (ks *Keystore) RestoreAskReady() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if !ks.ModelRestoreAsk {
		return false
	}
	if ks.restoreHeard {
		return true
	}
	for _, c := range ks.Contacts {
		if len(c.IdentityPub) == ed25519.PublicKeySize {
			return false
		}
	}
	return true
}

// RestoreAskDevices returns the other devices of the identity the
// questions are about: every device of the own graph but this one and
// the revoked ones, the device the backup came from marked
// (OwnDevice.BackupOrigin) after a restore with the file.
func (ks *Keystore) RestoreAskDevices() []OwnDevice {
	ks.mu.Lock()
	origin := append([]byte(nil), ks.RestoreOrigin...)
	ks.mu.Unlock()
	var out []OwnDevice
	for _, d := range ks.OwnDevices() {
		if d.State != keymodel.Revoked {
			d.BackupOrigin = len(origin) > 0 && bytes.Equal(d.ID[:], origin)
			out = append(out, d)
		}
	}
	return out
}

// RestoreAskDone records that the questions on the state of the
// identity's devices have been answered. keepRoot: no device was lost
// or seized, the root stays and the user, who holds this device,
// confirms it in the own graph; the contacts confirm it out of band.
func (ks *Keystore) RestoreAskDone(keepRoot bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.ModelRestoreAsk = false
	ks.RestoreOrigin = nil
	if !keepRoot || ks.ModelGraph == nil {
		return
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return
	}
	if g := ks.ModelGraph.Clone(); g != nil && g.ConfirmOutOfBand(me.ID()) == nil {
		ks.ModelGraph = g
	}
}

// ContactInDanger reports whether someone else may speak as contact pub
// (Contact.InDanger); false for an unknown key.
func (ks *Keystore) ContactInDanger(pub []byte) bool {
	c, ok := ks.GetContactByPub(pub)
	return ok && c.InDanger()
}

// VerifyFingerprintLines returns the lines of the out-of-band
// verification of contact pub, named name, by device: the fingerprints
// of its valid devices, to compare with the one each of them shows as
// its own, and the fingerprint of this device, to read to the contact.
// The safety number alone does not tell the contact from whoever holds
// its 24 words; the fingerprint of the device does.
func (ks *Keystore) VerifyFingerprintLines(pub []byte, name string) []string {
	own := ks.OwnFingerprint()
	ks.mu.Lock()
	var fps []string
	if i := ks.findContactIdxByPubLocked(pub); i >= 0 && ks.Contacts[i].ModelGraph != nil {
		g := ks.Contacts[i].ModelGraph
		now := time.Now().UTC().Unix()
		for _, id := range g.Devices() {
			if st, _ := g.State(id, now); st == keymodel.Valid {
				p, _ := g.Device(id)
				fps = append(fps, keymodel.Fingerprint(p))
			}
		}
	}
	ks.mu.Unlock()
	var out []string
	if len(fps) > 0 {
		out = append(out, i18n.T("devices.verify_contact_devices", name))
		out = append(out, fps...)
	}
	if own != "" {
		out = append(out, i18n.T("devices.verify_own_device", own))
	}
	return out
}
