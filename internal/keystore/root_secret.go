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
	"crypto/ed25519"
	"crypto/mlkem"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"neutrino/internal/keymodel"
)

// SecretAccess, when set, receives every opening of a secret kept in
// the RAM vault (the root private key, the passwords), with what it is
// and the operation that needs it: the debug output lists them.
var SecretAccess func(secret, op string)

func noteSecret(secret, op string) {
	if f := SecretAccess; f != nil {
		f(secret, op)
	}
}

// rootPubs is the public half of the identity keys, computed once from
// the vault and kept in clear: the public uses never open the private
// key.
type rootPubs struct {
	mu       sync.Mutex
	valid    bool
	identity ed25519.PublicKey
	mlkem    []byte
	mldsa    []byte
	root     *keymodel.RootPub
	old      *keymodel.RootPub
}

func (p *rootPubs) reset() {
	p.mu.Lock()
	p.valid, p.identity, p.mlkem, p.mldsa, p.root, p.old = false, nil, nil, nil, nil, nil
	p.mu.Unlock()
}

// pubsInit guards the allocation of Keystore.pub.
var pubsInit sync.Mutex

// pubs returns the public halves, computing them once.
func (ks *Keystore) pubs() *rootPubs {
	pubsInit.Lock()
	if ks.pub == nil {
		ks.pub = &rootPubs{}
	}
	p := ks.pub
	pubsInit.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.valid {
		return p
	}
	p.valid = true
	ks.IdentityKey.open(func(priv []byte) {
		if len(priv) == ed25519.PrivateKeySize {
			noteSecret("identity key", "public half")
			p.identity = append(ed25519.PublicKey(nil), priv[32:]...)
		}
	})
	ks.MLKEMKey.open(func(seed []byte) {
		if dk, err := mlkem.NewDecapsulationKey768(seed); err == nil {
			p.mlkem = dk.EncapsulationKey().Bytes()
		}
	})
	ks.MLDSAKey.open(func(seed []byte) {
		if len(seed) != mldsa65.SeedSize {
			return
		}
		var s [mldsa65.SeedSize]byte
		copy(s[:], seed)
		pub, _ := mldsa65.NewKeyFromSeed(&s)
		clear(s[:])
		var buf [mldsa65.PublicKeySize]byte
		pub.Pack(&buf)
		p.mldsa = buf[:]
	})
	rootOf := func(v vaultBytes, fallback vaultBytes) *keymodel.RootPub {
		var out *keymodel.RootPub
		open := func(seed []byte) {
			if len(seed) < 32 {
				return
			}
			noteSecret("root private key", "public half")
			if r, err := keymodel.RootFromSeed(seed[:32]); err == nil {
				pub := r.Public()
				out = &pub
			}
		}
		if v.isSet() {
			v.open(open)
		} else {
			fallback.open(open)
		}
		return out
	}
	p.root = rootOf(ks.ModelRootSeed, ks.IdentityKey)
	if ks.ModelOldRootSeed.isSet() {
		p.old = rootOf(ks.ModelOldRootSeed, vaultBytes{})
	}
	return p
}

// rootPubLocked returns the public half of the identity root.
func (ks *Keystore) rootPubLocked() (keymodel.RootPub, error) {
	if r := ks.pubs().root; r != nil {
		return *r, nil
	}
	return keymodel.RootPub{}, errNoRootSeed
}

// RootPub returns the public half of the identity root.
func (ks *Keystore) RootPub() (keymodel.RootPub, error) {
	return ks.rootPubLocked()
}

// rootSeedLocked opens the root seed for op and passes it to fn; nil
// without a root.
func (ks *Keystore) rootSeedLocked(op string, fn func(seed []byte)) {
	v := ks.ModelRootSeed
	if !v.isSet() {
		v = ks.IdentityKey
	}
	v.open(func(seed []byte) {
		if len(seed) < 32 {
			fn(nil)
			return
		}
		noteSecret("root private key", op)
		fn(seed[:32])
	})
}

// openRootLocked opens the identity root's private key for op.
func (ks *Keystore) openRootLocked(op string) (*keymodel.RootKey, error) {
	var r *keymodel.RootKey
	err := errNoRootSeed
	ks.rootSeedLocked(op, func(seed []byte) {
		if seed != nil {
			r, err = keymodel.RootFromSeed(seed)
		}
	})
	return r, err
}

// OpenRoot opens the identity root's private key for op (the proof of
// an indoor sync).
func (ks *Keystore) OpenRoot(op string) (*keymodel.RootKey, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.openRootLocked(op)
}

// oldRootPubLocked returns the public half of the root being replaced,
// nil without a substitution in progress.
func (ks *Keystore) oldRootPubLocked() *keymodel.RootPub {
	if ks.ModelSubstitution == nil {
		return nil
	}
	return ks.pubs().old
}

// openOldRootLocked opens the private key of the root being replaced
// for op; nil without a substitution in progress.
func (ks *Keystore) openOldRootLocked(op string) *keymodel.RootKey {
	if ks.ModelSubstitution == nil || !ks.ModelOldRootSeed.isSet() {
		return nil
	}
	var r *keymodel.RootKey
	ks.ModelOldRootSeed.open(func(seed []byte) {
		if len(seed) != 32 {
			return
		}
		noteSecret("old root private key", op)
		r, _ = keymodel.RootFromSeed(seed)
	})
	return r
}

// setIdentityKeysLocked replaces the identity key and its companions,
// moving each slice into the vault (zeroed there).
func (ks *Keystore) setIdentityKeysLocked(identity, mlkemKey, mldsaKey []byte) {
	ks.IdentityKey = newVaultBytes(identity)
	ks.MLKEMKey = newVaultBytes(mlkemKey)
	ks.MLDSAKey = newVaultBytes(mldsaKey)
	ks.pubs().reset()
}

// setRootSeedsLocked replaces the root seed and the seed of the root
// being replaced, moving each slice into the vault.
func (ks *Keystore) setRootSeedsLocked(seed, old []byte) {
	ks.ModelRootSeed = newVaultBytes(seed)
	ks.ModelOldRootSeed = newVaultBytes(old)
	ks.pubs().reset()
}

// rootKnockTagLocked returns the root's knock tag toward device to,
// computed once per root and device and kept (ModelRootTags): only the
// first knock toward a device opens the root's private key.
func (ks *Keystore) rootKnockTagLocked(rootID keymodel.KeyID, old bool, to keymodel.DevicePub) ([]byte, error) {
	key := rootID.String() + ":" + to.ID().String()
	if t, ok := ks.ModelRootTags[key]; ok {
		return t, nil
	}
	var root *keymodel.RootKey
	if old {
		root = ks.openOldRootLocked("knock root tag")
	} else {
		root, _ = ks.openRootLocked("knock root tag")
	}
	if root == nil || root.ID() != rootID {
		return nil, errNoRootSeed
	}
	tag, err := keymodel.RootKnockTag(root.KnockX25519(), to)
	if err != nil {
		return nil, err
	}
	if ks.ModelRootTags == nil {
		ks.ModelRootTags = map[string][]byte{}
	}
	ks.ModelRootTags[key] = tag
	return tag, nil
}

// AdoptIdentityKeysOf makes ks host other's identity: the same identity
// key, companions and root seed.
func (ks *Keystore) AdoptIdentityKeysOf(other *Keystore) {
	other.mu.Lock()
	id, kem, dsa, seed := other.IdentityKey.bytes(), other.MLKEMKey.bytes(), other.MLDSAKey.bytes(), other.ModelRootSeed.bytes()
	other.mu.Unlock()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.setIdentityKeysLocked(id, kem, dsa)
	ks.setRootSeedsLocked(seed, nil)
}
