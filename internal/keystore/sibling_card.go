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
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// A device still to confirm in an identity sends its siblings its card
// for that identity: its record, with the root's certificate of its
// device key, bound both ways to its file device. The card travels as an
// identity update (same layout, every envelope random, same storage,
// relay and acknowledgements), sealed under a key derived from the
// identity's root seed: only a device holding that root opens it, so a
// sibling that does not host the identity learns nothing of it. Opening
// the card only makes the device known to the identity, to confirm; the
// confirmation is still the code shown on its screen.

const siblingCardInfo = "neutrino-sibling-card-v1"

// The card is the device's record for the identity, carrying the
// certificate of its own device key alone and its binding to the file
// device (DeviceBinding).

// cardKeyLocked derives the sibling card key of the identity from its
// root seed; nil without a root.
func (ks *Keystore) cardKeyLocked() []byte {
	var key []byte
	ks.rootSeedLocked("sibling card key", func(seed []byte) {
		if seed == nil {
			return
		}
		k, err := hkdf.Key(sha256.New, seed, nil, siblingCardInfo, 32)
		if err == nil {
			key = k
		}
	})
	return key
}

// OwnDeviceToConfirm reports whether this device's key for the identity
// is still to confirm: so in the identity's own graph, or awaiting its
// confirmation after a restore from the words alone (ModelAwaitConfirm)
// while the graph holds no other valid device. The wait ends once one
// is there.
func (ks *Keystore) OwnDeviceToConfirm() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	dev := ks.modelDevicePubLocked()
	if ks.ModelGraph == nil || dev == nil {
		return false
	}
	now := time.Now().UTC().Unix()
	own := dev.ID()
	st, ok := ks.ModelGraph.State(own, now)
	if ok && st == keymodel.ToConfirm {
		return true
	}
	if !ks.ModelAwaitConfirm {
		return false
	}
	for _, id := range ks.ModelGraph.Devices() {
		if s, _ := ks.ModelGraph.State(id, now); id != own && s == keymodel.Valid {
			ks.ModelAwaitConfirm = false
			return false
		}
	}
	return true
}

// ownCardRecord returns this device's record for the identity with only
// the certificate of its own device key, and the hash of that record.
func (ks *Keystore) ownCardRecord() (DeviceRecord, []byte, error) {
	rec := ks.OwnDeviceRecord()
	if rec.ModelDevice == nil {
		return DeviceRecord{}, nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	rec.ModelValid = nil
	rec.ModelCerts = ownCert(rec.ModelCerts, rec.ModelDevice.ID())
	if len(rec.ModelCerts) == 0 {
		return DeviceRecord{}, nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return DeviceRecord{}, nil, err
	}
	h := sha256.Sum256(raw)
	return rec, h[:], nil
}

// ownCert returns the certificate of device among certs, alone.
func ownCert(certs []keymodel.DeviceCert, device keymodel.KeyID) []keymodel.DeviceCert {
	for _, c := range certs {
		if c.Device.ID() == device {
			return []keymodel.DeviceCert{c}
		}
	}
	return nil
}

// SiblingCardDue reports whether this device's card for the open
// identity is to emit: the device is still to confirm in the identity
// and its card changed since the last emission, or half of expiry passed
// since it (never when expiry is 0).
func (u *UnlockedSlot) SiblingCardDue(expiry time.Duration) bool {
	if u.Identity.IsDuress || !u.Identity.OwnDeviceToConfirm() {
		return false
	}
	_, h, err := u.Identity.ownCardRecord()
	if err != nil {
		return false
	}
	u.Identity.mu.Lock()
	last, at := u.Identity.SiblingCardHash, u.Identity.SiblingCardAt
	u.Identity.mu.Unlock()
	if !bytes.Equal(h, last) {
		return true
	}
	return expiry > 0 && time.Since(at) > expiry/2
}

// EmitSiblingCard stores this device's card for the open identity as a
// new blob for every sibling, in slots envelopes, all random, and
// records its hash and time on the identity, which the caller saves.
// emitted is false without siblings.
func (u *UnlockedSlot) EmitSiblingCard(path string, slots int) (emitted bool, err error) {
	_, h, err := u.Identity.ownCardRecord()
	if err != nil {
		return false, err
	}
	rec := u.OwnBoundRecord()
	if rec.Binding == nil || rec.ModelDevice == nil {
		return false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	rec.ModelValid = nil
	rec.ModelCerts = ownCert(rec.ModelCerts, rec.ModelDevice.ID())
	payload, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	u.Identity.mu.Lock()
	key := u.Identity.cardKeyLocked()
	u.Identity.mu.Unlock()
	if key == nil {
		return false, errNoRootSeed
	}
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if len(d.Siblings) == 0 {
			return false, nil
		}
		counter := d.BlobCounter + 1
		content, err := sealCard(key, slots, u.Identity.IdentityPubKey(), d.DeviceID, counter, payload)
		if err != nil {
			return false, err
		}
		if err := d.emitBlob(content, counter, time.Now()); err != nil {
			return false, err
		}
		d.UpdateSize = len(content)
		d.UpdateEnvelopes = slots
		emitted = true
		return true, nil
	})
	if emitted {
		u.Identity.mu.Lock()
		u.Identity.SiblingCardHash = h
		u.Identity.SiblingCardAt = time.Now().UTC()
		u.Identity.mu.Unlock()
	}
	return emitted, err
}

// sealCard lays payload out as an update (sealForDevices) with slots
// envelopes, all random, and the content sealed under the card key.
func sealCard(key []byte, slots int, rootPub, emitterID []byte, counter uint64, payload []byte) ([]byte, error) {
	out := binary.BigEndian.AppendUint16(nil, uint16(slots))
	envs := make([]byte, slots*EnvelopeSize)
	if _, err := rand.Read(envs); err != nil {
		return nil, err
	}
	out = append(out, envs...)
	inner, err := devchan.SealUpdate(key, emitterID, counter, append(append([]byte(nil), rootPub...), payload...))
	if err != nil {
		return nil, err
	}
	return append(out, inner...), nil
}

// openCard opens blob b as a sibling card under key.
func openCard(key []byte, b devchan.Blob) (DeviceRecord, bool) {
	c := b.Content
	if len(c) < 2 {
		return DeviceRecord{}, false
	}
	n := int(binary.BigEndian.Uint16(c))
	if len(c) < 2+n*EnvelopeSize {
		return DeviceRecord{}, false
	}
	inner := b
	inner.Content = c[2+n*EnvelopeSize:]
	plain, ok := devchan.OpenUpdate(key, inner)
	if !ok || len(plain) < ed25519.PublicKeySize {
		return DeviceRecord{}, false
	}
	var rec DeviceRecord
	if json.Unmarshal(plain[ed25519.PublicKeySize:], &rec) != nil {
		return DeviceRecord{}, false
	}
	return rec, true
}

// checkCard reports whether rec, a card carried by a blob emitter
// emitted, is the record of emitter for the identity of root: its
// device key certified by root and bound to emitter's file device.
func checkCard(rec DeviceRecord, root keymodel.RootPub, emitter SiblingEntry, now int64) bool {
	if rec.ModelDevice == nil || !bytes.Equal(rec.DeviceID, emitter.DeviceID) {
		return false
	}
	certs := ownCert(rec.ModelCerts, rec.ModelDevice.ID())
	if len(certs) != 1 {
		return false
	}
	c := certs[0]
	rid := root.ID()
	if c.Root != rid || !root.Verify(keymodel.CertMsg(c.Root, c.Device, c.Issued), c.RootSig) {
		return false
	}
	return bindingHolds(rec, []keymodel.KeyID{rid}, emitter.Device, now)
}

// TrySiblingCards tries, once per session, every stored blob of another
// sibling, in any state, as a sibling card of the open identity, and
// takes each valid one: its device joins the identity's known devices
// and its certificate the own graph, to confirm. Saves the slot and
// reports whether anything changed.
func (u *UnlockedSlot) TrySiblingCards(path string) (bool, error) {
	if u.Identity.IsDuress {
		return false, nil
	}
	root, err := u.Identity.RootPub()
	if err != nil {
		return false, nil
	}
	u.Identity.mu.Lock()
	key := u.Identity.cardKeyLocked()
	u.Identity.mu.Unlock()
	if key == nil {
		return false, nil
	}
	d, ok := u.Devices()
	if !ok {
		return false, nil
	}
	bc := u.BindingCheck()
	changed := false
	for _, sb := range d.Blobs {
		b := sb.Blob
		if bytes.Equal(b.EmitterID, d.DeviceID) || !u.firstCardTry(b.ID()) {
			continue
		}
		i, ok := d.siblingIndex(b.EmitterID)
		if !ok {
			continue
		}
		rec, ok := openCard(key, b)
		if !ok || !checkCard(rec, root, d.Siblings[i], bc.now) {
			continue
		}
		if u.Identity.takeSiblingCard(rec, bc) {
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, u.SaveSlot(path)
}

// firstCardTry records blob id as tried as a sibling card in this
// session; false if it already was.
func (u *UnlockedSlot) firstCardTry(id []byte) bool {
	u.cardsMu.Lock()
	defer u.cardsMu.Unlock()
	if u.cardsTried == nil {
		u.cardsTried = map[string]bool{}
	}
	k := string(id)
	if u.cardsTried[k] {
		return false
	}
	u.cardsTried[k] = true
	return true
}

// takeSiblingCard adds the certificate of rec, a checked sibling card,
// to the own graph and rec to the known devices (mergeRecordLocked);
// reports whether either changed.
func (ks *Keystore) takeSiblingCard(rec DeviceRecord, bc *BindingCheck) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	changed := ks.mergeSiblingCertsLocked(rec)
	if _, c := ks.mergeRecordLocked(rec, bc); c {
		changed = true
	}
	return changed
}
