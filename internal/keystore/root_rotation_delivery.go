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
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// A new root reaches the other devices hosting the identity as a blob of
// the device channel encrypted to the recipient's device key for the
// identity (keymodel.DevicePub.Seal), never derived from the root.
// Whoever holds only the previous root cannot read the new one; the
// blob can rest on every sibling and be relayed, only the recipient
// identity's slot opens it.

// rootRotationLabel binds the content of a rotation blob.
const rootRotationLabel = "neutrino-root-rotation-v1"

// rootRotationContent is what a rotation blob carries, encrypted to the
// recipient's device key for the identity: the new root, signed with the root it
// replaces (Ed25519, plus ML-DSA-65 in parallel, never blocking), bound
// to the emitting device and the blob's counter.
type rootRotationContent struct {
	Label          string `json:"label"`
	EmitterID      []byte `json:"emitter_id"`
	Counter        uint64 `json:"counter"`
	Username       string `json:"username"`
	Ts             string `json:"ts"`
	NewIdentityKey []byte `json:"new_identity_key"`
	NewMLKEMKey    []byte `json:"new_mlkem_key"`
	NewMLDSAKey    []byte `json:"new_mldsa_key"`
	Sig            []byte `json:"sig"`
	SigMLDSA       []byte `json:"sig_mldsa,omitempty"`
	// Substitution is the substitution of the identity's root the new
	// root comes with.
	Substitution *keymodel.RootSubstitution `json:"substitution,omitempty"`
}

// RootRotation is a new root opened from a rotation blob, signed with
// the identity's current root: adopting it moves the identity one
// rotation forward.
type RootRotation struct {
	EmitterID      []byte
	NewIdentityKey []byte
	NewMLKEMKey    []byte
	NewMLDSAKey    []byte
	Substitution   *keymodel.RootSubstitution
}

// EmitRootRotations stores, during a root rotation of the open identity,
// one rotation blob for every pending device (RootRotationPendingDevices)
// that is a sibling of this file and whose device key for the identity
// is known, and has
// none yet for this rotation. A pending device outside the sibling
// network leaves the pending list: it cannot receive the rotation (it is
// shown as outside the network). Returns how many blobs were stored.
func (u *UnlockedSlot) EmitRootRotations(path string) (int, error) {
	ks := u.Identity
	ks.mu.Lock()
	username := ks.Username
	sub := ks.ModelSubstitution
	pending := make([][]byte, 0, len(ks.RootRotationPendingDevices))
	for _, id := range ks.RootRotationPendingDevices {
		if !hasID(ks.RootRotationSentDevices, id) {
			pending = append(pending, append([]byte(nil), id...))
		}
	}
	known := make(map[shared.HexKey]DeviceRecord, len(ks.KnownDevices))
	for _, d := range ks.KnownDevices {
		known[shared.KeyOf(d.DeviceID)] = d
	}
	if len(pending) == 0 || !ks.OldIdentityKey.isSet() {
		ks.mu.Unlock()
		return 0, nil
	}
	noteSecret("root private key", "root rotation to the siblings")
	oldPriv := ed25519.PrivateKey(ks.OldIdentityKey.bytes())
	oldMLDSA := ks.OldMLDSAKey.bytes()
	newIdentityKey := ks.IdentityKey.bytes()
	newMLKEMKey := ks.MLKEMKey.bytes()
	newMLDSAKey := ks.MLDSAKey.bytes()
	ks.mu.Unlock()
	defer func() {
		clear(oldPriv)
		clear(oldMLDSA)
		clear(newIdentityKey)
		clear(newMLKEMKey)
		clear(newMLDSAKey)
	}()
	if len(oldPriv) != ed25519.PrivateKeySize || len(newIdentityKey) != ed25519.PrivateKeySize {
		return 0, nil
	}
	newPub := ed25519.PrivateKey(newIdentityKey).Public().(ed25519.PublicKey)

	var sent, outside [][]byte
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		for _, id := range pending {
			if _, isSibling := d.siblingIndex(id); !isSibling {
				outside = append(outside, id)
				continue
			}
			rec, ok := known[shared.KeyOf(id)]
			if !ok || rec.ModelDevice == nil {
				continue
			}
			counter := d.BlobCounter + 1
			ts := time.Now().UTC().Format(time.RFC3339)
			c := rootRotationContent{
				Label:          rootRotationLabel,
				EmitterID:      append([]byte(nil), d.DeviceID...),
				Counter:        counter,
				Username:       username,
				Ts:             ts,
				NewIdentityKey: newIdentityKey,
				NewMLKEMKey:    newMLKEMKey,
				NewMLDSAKey:    newMLDSAKey,
				Sig:            shared.SignRootRotation(oldPriv, newPub, username, ts),
				Substitution:   sub,
			}
			if len(oldMLDSA) > 0 {
				c.SigMLDSA = shared.SignRootRotationMLDSA(oldMLDSA, newPub, username, ts)
			}
			plain, err := json.Marshal(c)
			if err != nil {
				return false, errors.New(i18n.T("keystore.err_marshal", err))
			}
			sealed, err := rec.ModelDevice.Seal(plain)
			if err != nil {
				continue
			}
			content, err := base64.StdEncoding.DecodeString(sealed)
			if err != nil {
				return false, err
			}
			if err := d.emitBlob(content, counter, time.Now()); err != nil {
				return false, err
			}
			sent = append(sent, id)
		}
		return len(sent) > 0, nil
	})
	if err != nil {
		return 0, err
	}
	if len(sent) == 0 && len(outside) == 0 {
		return 0, nil
	}
	ks.mu.Lock()
	ks.RootRotationSentDevices = append(ks.RootRotationSentDevices, sent...)
	for _, id := range outside {
		ks.dropRootRotationDeviceLocked(id)
	}
	ks.maybeFinalizeRootRotationLocked()
	ks.mu.Unlock()
	return len(sent), u.SaveSlot(path)
}

// dropRootRotationDeviceLocked removes id from the devices pending for
// the current root rotation. The caller holds ks.mu.
func (ks *Keystore) dropRootRotationDeviceLocked(id []byte) bool {
	for i, d := range ks.RootRotationPendingDevices {
		if bytes.Equal(d, id) {
			ks.RootRotationPendingDevices = append(ks.RootRotationPendingDevices[:i], ks.RootRotationPendingDevices[i+1:]...)
			return true
		}
	}
	return false
}

// OpenRootRotations returns the rotations, among the stored blobs of
// other devices, that open with the identity's device key and are
// signed with its current root, so each applies to the identity as it
// is now. Leaves no mark: a blob that does not open stays for
// TryUpdates.
func (u *UnlockedSlot) OpenRootRotations() []RootRotation {
	ks := u.Identity
	if ks.IsDuress {
		return nil
	}
	ks.mu.Lock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	ks.mu.Unlock()
	curPub := ks.IdentityPubKey()
	curMLDSAPub := ks.MLDSAPubBytes()
	if err != nil || len(curPub) == 0 {
		return nil
	}
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	var out []RootRotation
	for _, sb := range d.Blobs {
		b := sb.Blob
		if bytes.Equal(b.EmitterID, d.DeviceID) {
			continue
		}
		rot, ok := openRootRotation(me, b, curPub, curMLDSAPub)
		if ok {
			out = append(out, rot)
		}
	}
	return out
}

// openRootRotation opens blob b with the device key me and
// checks that it is a rotation bound to b, signed with curPub (the
// ML-DSA-65 signature, when both sides have the key, must verify too).
func openRootRotation(me *keymodel.DeviceKey, b devchan.Blob, curPub ed25519.PublicKey, curMLDSAPub []byte) (RootRotation, bool) {
	plain, err := me.Open(base64.StdEncoding.EncodeToString(b.Content))
	if err != nil {
		return RootRotation{}, false
	}
	var c rootRotationContent
	if json.Unmarshal(plain, &c) != nil || c.Label != rootRotationLabel ||
		!bytes.Equal(c.EmitterID, b.EmitterID) || c.Counter != b.Counter ||
		len(c.NewIdentityKey) != ed25519.PrivateKeySize {
		return RootRotation{}, false
	}
	newPub, ok := ed25519.PrivateKey(c.NewIdentityKey).Public().(ed25519.PublicKey)
	if !ok || !shared.VerifyRootRotation(curPub, newPub, c.Username, c.Ts, c.Sig) {
		return RootRotation{}, false
	}
	if len(curMLDSAPub) > 0 && len(c.SigMLDSA) > 0 && !shared.VerifyRootRotationMLDSA(curMLDSAPub, newPub, c.Username, c.Ts, c.SigMLDSA) {
		return RootRotation{}, false
	}
	return RootRotation{
		EmitterID:      append([]byte(nil), b.EmitterID...),
		NewIdentityKey: c.NewIdentityKey,
		NewMLKEMKey:    c.NewMLKEMKey,
		NewMLDSAKey:    c.NewMLDSAKey,
		Substitution:   c.Substitution,
	}, true
}

// ForgetOwnBlobMarks removes the open identity's marks from every stored
// blob, so TryUpdates tries them again: called after the identity
// adopted a new root, under which blobs it failed to open may now open.
func (u *UnlockedSlot) ForgetOwnBlobMarks(path string) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		changed := false
		err := u.withKi(func(ki []byte) error {
			for i := range d.Blobs {
				mark := blobMark(ki, d.Blobs[i].Blob.ID())
				marks := d.Blobs[i].Marks[:0]
				for _, m := range d.Blobs[i].Marks {
					if bytes.Equal(m, mark) {
						changed = true
						continue
					}
					marks = append(marks, m)
				}
				d.Blobs[i].Marks = marks
			}
			return nil
		})
		return changed, err
	})
}
