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
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/tyler-smith/go-bip39"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// NewRootWords returns the seed of a new identity root and its 24 words.
func NewRootWords() (seed []byte, words []string, err error) {
	seed = make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	m, err := bip39.NewMnemonic(seed)
	if err != nil {
		return nil, nil, errors.New(i18n.T("keystore.err_bip39_encode", err))
	}
	return seed, strings.Fields(m), nil
}

// StartRootSubstitution replaces the identity's root with the one of
// seed (NewRootWords): the identity key comes from seed as on a restore,
// ML-KEM and ML-DSA are new. The new root certifies this device and the
// devices inUse, the other devices of the own graph the user indicated
// as in use; the substitution, signed by both roots and by this device,
// goes to the contacts and, with the new root, to the devices inUse.
// This device moves to the new graph at once.
func (ks *Keystore) StartRootSubstitution(seed []byte, inUse []keymodel.KeyID) error {
	if len(seed) != 32 {
		return errors.New(i18n.T("keystore.err_root_rotation_invalid_material"))
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.OldIdentityKey.isSet() || ks.ModelSubstitution != nil {
		return errors.New(i18n.T("keystore.err_root_rotation_already_pending"))
	}
	old, err := ks.modelRootLocked()
	if err != nil {
		return err
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	newRoot, err := keymodel.RootFromSeed(seed)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	devices := []keymodel.DevicePub{me.Public()}
	for _, id := range inUse {
		st, ok := ks.ModelGraph.State(id, now)
		p, _ := ks.ModelGraph.Device(id)
		if !ok || st == keymodel.Revoked || id == me.ID() {
			return ErrRemovalTarget
		}
		devices = append(devices, p)
	}
	identityKey := ed25519.NewKeyFromSeed(seed)
	newMLKEM, err := mlkem.GenerateKey768()
	if err != nil {
		return errors.New(i18n.T("keystore.err_gen_mlkem_key", err))
	}
	newMLDSASeed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(newMLDSASeed); err != nil {
		return errors.New(i18n.T("keystore.err_gen_mldsa_key", err))
	}
	ks.applyNewRootLocked([]byte(identityKey), newMLKEM.Bytes(), newMLDSASeed)
	identity := keymodel.CardLegacy{Identity: ks.IdentityPubKey(), MLKEM: ks.MLKEMPubBytes(), MLDSA: ks.MLDSAPubBytes()}
	sub := keymodel.NewRootSubstitution(old, newRoot, identity, devices, now)
	sub.Endorse(me)
	ks.switchRootLocked(sub, seed, me, now)
	return nil
}

// AdoptRootRotation applies a new root received from another device of
// the identity, in a rotation blob, with its substitution: only when
// this device is among those the new root certifies.
func (ks *Keystore) AdoptRootRotation(r RootRotation) error {
	if len(r.NewIdentityKey) != ed25519.PrivateKeySize || r.Substitution == nil {
		return errors.New(i18n.T("keystore.err_root_rotation_invalid_material"))
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if bytes.Equal(ks.IdentityKey, r.NewIdentityKey) {
		return nil
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	now := time.Now().UTC().Unix()
	if r.Substitution.Check(ks.ModelGraph, now) == keymodel.Rejected || !listed(*r.Substitution, me.ID()) {
		return errors.New(i18n.T("keystore.err_root_rotation_invalid_material"))
	}
	seed := r.NewIdentityKey[:32]
	if root, err := keymodel.RootFromSeed(seed); err != nil || root.ID() != r.Substitution.NewRoot.ID() {
		return errors.New(i18n.T("keystore.err_root_rotation_invalid_material"))
	}
	ks.applyNewRootLocked(r.NewIdentityKey, r.NewMLKEMKey, r.NewMLDSAKey)
	ks.switchRootLocked(*r.Substitution, seed, me, now)
	return nil
}

// listed reports whether device id is among those s certifies.
func listed(s keymodel.RootSubstitution, id keymodel.KeyID) bool {
	for _, d := range s.Devices {
		if d.ID() == id {
			return true
		}
	}
	return false
}

// switchRootLocked moves the identity to the root of seed and to the new
// graph of sub, keeping the root replaced and its graph for the
// contacts that have not applied sub yet; the devices left out of sub
// no longer receive the identity.
func (ks *Keystore) switchRootLocked(sub keymodel.RootSubstitution, seed []byte, me *keymodel.DeviceKey, now int64) {
	ks.ModelOldRootSeed = append([]byte(nil), ks.ModelRootSeed...)
	if len(ks.ModelOldRootSeed) != 32 {
		ks.ModelOldRootSeed = append([]byte(nil), ks.OldIdentityKey.bytes()[:32]...)
	}
	ks.ModelOldGraph = ks.ModelGraph
	ks.ModelRootSeed = append([]byte(nil), seed...)
	g := keymodel.NewGraphFromSubstitution(sub, now)
	if root, err := keymodel.RootFromSeed(seed); err == nil {
		g.Certify(root)
	}
	endorseListedLocked(g, me)
	ks.ModelGraph = g
	ks.ModelSubstitution = &sub
	ks.ModelRenewal = nil
	var pending [][]byte
	for _, id := range ks.RootRotationPendingDevices {
		for _, rec := range ks.KnownDevices {
			if bytes.Equal(rec.DeviceID, id) && rec.ModelDevice != nil && listed(sub, rec.ModelDevice.ID()) {
				pending = append(pending, id)
			}
		}
	}
	ks.RootRotationPendingDevices = pending
}

// endorseListedLocked endorses, with me, the certificates of the devices
// of g that entered after me, so that g's chain alone lets a holder add
// them.
func endorseListedLocked(g *keymodel.Graph, me *keymodel.DeviceKey) {
	after := false
	for _, id := range g.Devices() {
		if id == me.ID() {
			after = true
			continue
		}
		if !after {
			continue
		}
		c, _ := g.Cert(id)
		c.Endorse(me)
		_ = g.AddEndorsement(id, c.Endorsements[len(c.Endorsements)-1])
	}
}

// oldRootLocked returns the root this identity replaced while its
// substitution is announced, nil otherwise.
func (ks *Keystore) oldRootLocked() *keymodel.RootKey {
	if ks.ModelSubstitution == nil || len(ks.ModelOldRootSeed) != 32 {
		return nil
	}
	r, err := keymodel.RootFromSeed(ks.ModelOldRootSeed)
	if err != nil || r.ID() != ks.ModelSubstitution.OldRoot {
		return nil
	}
	return r
}

// substitutionPendingForLocked reports whether contact pub has not
// applied the substitution of this identity's root yet.
func (ks *Keystore) substitutionPendingForLocked(pub []byte) bool {
	if ks.ModelSubstitution == nil {
		return false
	}
	for _, p := range ks.RootRotationPendingContacts {
		if bytes.Equal(p, pub) {
			return true
		}
	}
	return false
}

// RootSubstitutionToConfirm returns the substitution of the identity's
// root another device started that this device has not endorsed yet.
func (ks *Keystore) RootSubstitutionToConfirm() (keymodel.RootSubstitution, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelSubstitution == nil || ks.ModelSubstitution.Endorsed(me.ID()) {
		return keymodel.RootSubstitution{}, false
	}
	return *ks.ModelSubstitution, true
}

// CosignRootSubstitution endorses, with this device, the substitution of
// the identity's root in progress and the certificates of the devices
// it lists after this one.
func (ks *Keystore) CosignRootSubstitution() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelSubstitution == nil {
		return ErrNoModelDevice
	}
	if ks.ModelSubstitution.Endorsed(me.ID()) {
		return nil
	}
	sub := *ks.ModelSubstitution
	sub.Endorsements = append([]keymodel.Endorsement(nil), sub.Endorsements...)
	sub.Endorse(me)
	ks.ModelSubstitution = &sub
	if g := ks.ModelGraph.Clone(); g != nil {
		endorseListedLocked(g, me)
		ks.ModelGraph = g
	}
	return nil
}

// MergeOwnSubstitution adds to the substitution of the identity's root
// in progress the endorsements of other, the same one seen by another
// device of the identity. Reports whether it changed.
func (ks *Keystore) MergeOwnSubstitution(other keymodel.RootSubstitution) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelSubstitution == nil {
		return false
	}
	sub := *ks.ModelSubstitution
	sub.Endorsements = append([]keymodel.Endorsement(nil), sub.Endorsements...)
	if !sub.Merge(other, ks.ModelOldGraph) {
		return false
	}
	ks.ModelSubstitution = &sub
	return true
}

// ContactRootChange reports what happened to a substitution of a
// contact's root this device received.
type ContactRootChange struct {
	Username string
	// OldPub and NewPub are the contact's identity key before and after;
	// NewPub is empty while the substitution waits.
	OldPub, NewPub []byte
	// Pending reports a substitution kept waiting for an out-of-band
	// verification: without enough endorsements, or concurrent.
	Pending bool
	// Again reports a substitution this device had already applied,
	// announced again: only the confirmation is due.
	Again bool
}

// takeContactSubstitutionLocked merges sub, a substitution of contact
// i's root, with the copies of it this device holds, and applies the
// only one with the endorsements of enough active devices; the others
// wait. Reports whether the keystore changed, and what to announce.
func (ks *Keystore) takeContactSubstitutionLocked(i int, sub keymodel.RootSubstitution, now int64) (bool, *ContactRootChange) {
	c := &ks.Contacts[i]
	if c.ModelRoot != nil && sub.NewRoot.ID() == c.ModelRoot.ID() {
		// Already applied: the sender has not received the confirmation.
		return false, &ContactRootChange{Username: c.Username, NewPub: append([]byte(nil), c.IdentityPub...), Again: true}
	}
	if c.ModelGraph == nil || sub.Check(c.ModelGraph, now) == keymodel.Rejected {
		return false, nil
	}
	changed, isNew := false, true
	for k := range c.ModelSubstitutions {
		if c.ModelSubstitutions[k].ID() == sub.ID() {
			isNew = false
			if c.ModelSubstitutions[k].Merge(sub, c.ModelGraph) {
				changed = true
			}
		}
	}
	if isNew {
		fresh := sub
		fresh.Endorsements = nil
		fresh.Merge(sub, c.ModelGraph)
		c.ModelSubstitutions = append(c.ModelSubstitutions, fresh)
		changed = true
	}
	if !changed {
		return false, nil
	}
	pending := 0
	for _, s := range c.ModelSubstitutions {
		if s.Check(c.ModelGraph, now) != keymodel.Rejected {
			pending++
		}
	}
	if winner, ok := keymodel.Decide(c.ModelGraph, c.ModelSubstitutions, now); ok && pending == 1 {
		return true, ks.applyContactSubstitutionLocked(i, winner, now)
	}
	if isNew {
		return true, &ContactRootChange{Username: c.Username, OldPub: append([]byte(nil), c.IdentityPub...), Pending: true}
	}
	return true, nil
}

// applyContactSubstitutionLocked moves contact i to the root of sub and
// its new graph, with the identity keys sub carries; the verification
// level stays, the continuity being certified by the contact's devices.
func (ks *Keystore) applyContactSubstitutionLocked(i int, sub keymodel.RootSubstitution, now int64) *ContactRootChange {
	c := &ks.Contacts[i]
	old := append([]byte(nil), c.IdentityPub...)
	if c.ModelRoot != nil && c.ModelGraph != nil {
		c.ModelOldRoot, c.ModelOldGraph = c.ModelRoot, c.ModelGraph
	}
	root := sub.NewRoot
	c.ModelRoot = &root
	c.ModelGraph = keymodel.NewGraphFromSubstitution(sub, now)
	c.IdentityPub = append([]byte(nil), sub.Identity.Identity...)
	if len(sub.Identity.MLKEM) > 0 {
		c.MLKEMPub = append([]byte(nil), sub.Identity.MLKEM...)
	}
	if len(sub.Identity.MLDSA) > 0 {
		c.MLDSAPub = append([]byte(nil), sub.Identity.MLDSA...)
	}
	c.ModelSubstitutions = nil
	if ks.renamed == nil {
		ks.renamed = map[shared.HexKey][]byte{}
	}
	ks.renamed[shared.KeyOf(old)] = append([]byte(nil), c.IdentityPub...)
	for gi := range ks.SavedGroups {
		for mi := range ks.SavedGroups[gi].Members {
			if bytes.Equal(ks.SavedGroups[gi].Members[mi].IdentityPub, old) {
				ks.SavedGroups[gi].Members[mi].IdentityPub = append([]byte(nil), c.IdentityPub...)
			}
		}
	}
	return &ContactRootChange{Username: c.Username, OldPub: old, NewPub: append([]byte(nil), c.IdentityPub...)}
}

// ContactSubstitutions returns the substitutions of contact pub's root
// waiting for an out-of-band verification, with the security code each
// new root would give.
func (ks *Keystore) ContactSubstitutions(pub []byte) []keymodel.RootSubstitution {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	i := ks.findContactIdxByPubLocked(pub)
	if i < 0 {
		return nil
	}
	return append([]keymodel.RootSubstitution(nil), ks.Contacts[i].ModelSubstitutions...)
}

// ChooseContactSubstitution applies, after an out-of-band verification,
// the substitution of contact pub's root with id, and drops the others;
// with no id given it drops them all, keeping the root the contact has.
func (ks *Keystore) ChooseContactSubstitution(pub []byte, id *keymodel.KeyID) (*ContactRootChange, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	i := ks.findContactIdxByPubLocked(pub)
	if i < 0 {
		return nil, ErrNoModelDevice
	}
	c := &ks.Contacts[i]
	if id == nil {
		c.ModelSubstitutions = nil
		return nil, nil
	}
	now := time.Now().UTC().Unix()
	for _, s := range c.ModelSubstitutions {
		if s.ID() == *id && s.Check(c.ModelGraph, now) != keymodel.Rejected {
			return ks.applyContactSubstitutionLocked(i, s, now), nil
		}
	}
	return nil, ErrNoModelDevice
}
