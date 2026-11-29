package keymodel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// KeyID identifies a public key: SHA-256 of all its public parts.
type KeyID [32]byte

// Less orders key IDs bytewise.
func (k KeyID) Less(o KeyID) bool { return bytes.Compare(k[:], o[:]) < 0 }

// IsZero reports whether k is the zero ID.
func (k KeyID) IsZero() bool { return k == KeyID{} }

// String returns the ID in hex.
func (k KeyID) String() string { return hex.EncodeToString(k[:]) }

// ErrBadKey is returned for malformed key material.
var ErrBadKey = errors.New("keymodel: malformed key material")

// HybridPub is the public half of a hybrid signing key: Ed25519 plus
// ML-DSA-65. A signature is valid only if both halves verify.
type HybridPub struct {
	Ed    []byte `json:"ed"`
	MLDSA []byte `json:"mldsa"`
}

// HybridSig is a hybrid signature: both halves are mandatory.
type HybridSig struct {
	Ed    []byte `json:"ed"`
	MLDSA []byte `json:"mldsa"`
}

// HybridSigner is the private half of a hybrid signing key.
type HybridSigner struct {
	ed    ed25519.PrivateKey
	mldsa *mldsa65.PrivateKey
	seed  [32 + mldsa65.SeedSize]byte
}

// GenerateHybridSigner creates a random hybrid signing key.
func GenerateHybridSigner() (*HybridSigner, error) {
	var seed [32 + mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return HybridSignerFromSeed(seed[:])
}

// HybridSignerFromSeed rebuilds a hybrid signing key from its seed: 32
// bytes of Ed25519 seed followed by the ML-DSA-65 seed.
func HybridSignerFromSeed(seed []byte) (*HybridSigner, error) {
	if len(seed) != 32+mldsa65.SeedSize {
		return nil, ErrBadKey
	}
	s := &HybridSigner{}
	copy(s.seed[:], seed)
	s.ed = ed25519.NewKeyFromSeed(seed[:32])
	var ms [mldsa65.SeedSize]byte
	copy(ms[:], seed[32:])
	_, s.mldsa = mldsa65.NewKeyFromSeed(&ms)
	return s, nil
}

// Seed returns the seed that rebuilds this key with HybridSignerFromSeed.
func (s *HybridSigner) Seed() []byte { return append([]byte(nil), s.seed[:]...) }

// Public returns the public half.
func (s *HybridSigner) Public() HybridPub {
	mp, _ := s.mldsa.Public().(*mldsa65.PublicKey).MarshalBinary()
	return HybridPub{
		Ed:    append([]byte(nil), s.ed.Public().(ed25519.PublicKey)...),
		MLDSA: mp,
	}
}

// Ed25519 returns the Ed25519 private half, for the protocols that need
// a plain Ed25519 key (the onion address).
func (s *HybridSigner) Ed25519() ed25519.PrivateKey { return s.ed }

// sign signs the canonical message msg with both halves.
func (s *HybridSigner) sign(msg []byte) HybridSig {
	sig := make([]byte, mldsa65.SignatureSize)
	_ = mldsa65.SignTo(s.mldsa, msg, nil, true, sig)
	return HybridSig{Ed: ed25519.Sign(s.ed, msg), MLDSA: sig}
}

// verify checks a hybrid signature over msg: both halves must verify.
func (p HybridPub) verify(msg []byte, sig HybridSig) bool {
	if len(p.Ed) != ed25519.PublicKeySize || len(sig.Ed) != ed25519.SignatureSize {
		return false
	}
	if len(sig.MLDSA) != mldsa65.SignatureSize {
		return false
	}
	if !ed25519.Verify(ed25519.PublicKey(p.Ed), msg, sig.Ed) {
		return false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(p.MLDSA); err != nil {
		return false
	}
	return mldsa65.Verify(&pk, msg, nil, sig.MLDSA)
}

// valid reports whether the public key is well formed.
func (p HybridPub) valid() bool {
	if len(p.Ed) != ed25519.PublicKeySize {
		return false
	}
	var pk mldsa65.PublicKey
	return pk.UnmarshalBinary(p.MLDSA) == nil
}

func (p HybridPub) encode(e *encoder) { e.bytes(p.Ed).bytes(p.MLDSA) }

// ID returns the key ID of the public key.
func (p HybridPub) ID() KeyID {
	h := sha256.New()
	h.Write(newEncoder("hybrid-pub").bytes(p.Ed).bytes(p.MLDSA).out())
	var id KeyID
	copy(id[:], h.Sum(nil))
	return id
}
