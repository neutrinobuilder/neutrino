package keymodel

import (
	"crypto/ecdh"
	"crypto/sha256"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/hkdf"
)

// RootPub is the public half of an identity root: a hybrid signing key and
// an X25519 key used only for the knock tag of a device not yet known to
// the contacts.
type RootPub struct {
	Sign  HybridPub `json:"sign"`
	Knock []byte    `json:"knock"`
}

// ID returns the root's key ID.
func (p RootPub) ID() KeyID {
	e := newEncoder("root-pub")
	p.Sign.encode(e)
	e.bytes(p.Knock)
	var id KeyID
	copy(id[:], hashOf(e.out()))
	return id
}

// Valid reports whether every part is well formed.
func (p RootPub) Valid() bool {
	if !p.Sign.valid() {
		return false
	}
	_, err := ecdh.X25519().NewPublicKey(p.Knock)
	return err == nil
}

// Verify checks a hybrid signature made by the root.
func (p RootPub) Verify(msg []byte, sig HybridSig) bool { return p.Sign.verify(msg, sig) }

// RootKey is the private identity root.
type RootKey struct {
	signer *HybridSigner
	knock  *ecdh.PrivateKey
}

// RootFromSeed derives the root deterministically from the identity seed
// (the 32 bytes the 24 words encode), so the words alone rebuild it. The
// Ed25519 half uses the seed itself, so it is the identity key the
// contacts already know; the ML-DSA-65 half and the knock X25519 key come
// from the seed through HKDF.
func RootFromSeed(seed []byte) (*RootKey, error) {
	if len(seed) < 32 {
		return nil, ErrBadKey
	}
	r := hkdf.New(sha256.New, seed[:32], nil, []byte("neutrino-root-v1"))
	buf := make([]byte, mldsa65.SeedSize+32)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	s, err := HybridSignerFromSeed(append(append([]byte(nil), seed[:32]...), buf[:mldsa65.SeedSize]...))
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(buf[mldsa65.SeedSize:])
	if err != nil {
		return nil, ErrBadKey
	}
	return &RootKey{signer: s, knock: x}, nil
}

// Public returns the public half.
func (k *RootKey) Public() RootPub {
	return RootPub{Sign: k.signer.Public(), Knock: k.knock.PublicKey().Bytes()}
}

// ID returns the root's key ID.
func (k *RootKey) ID() KeyID { return k.Public().ID() }

// Signer returns the signing half.
func (k *RootKey) Signer() *HybridSigner { return k.signer }

// KnockX25519 returns the X25519 key used only for the knock tag.
func (k *RootKey) KnockX25519() *ecdh.PrivateKey { return k.knock }
