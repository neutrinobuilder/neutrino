package keymodel

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"

	"neutrino/internal/shared"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// DevicePub is the public half of a per-identity device key: a hybrid
// signing key and a hybrid encryption key (X25519 + ML-KEM-768), two
// distinct key pairs.
type DevicePub struct {
	Sign   HybridPub `json:"sign"`
	EncX   []byte    `json:"enc_x"`
	EncKEM []byte    `json:"enc_kem"`
}

// ID returns the device's key ID, over every public part.
func (p DevicePub) ID() KeyID {
	e := newEncoder("device-pub")
	p.encode(e)
	var id KeyID
	copy(id[:], hashOf(e.out()))
	return id
}

func (p DevicePub) encode(e *encoder) {
	p.Sign.encode(e)
	e.bytes(p.EncX).bytes(p.EncKEM)
}

// Valid reports whether every part is well formed.
func (p DevicePub) Valid() bool {
	if !p.Sign.valid() {
		return false
	}
	if _, err := ecdh.X25519().NewPublicKey(p.EncX); err != nil {
		return false
	}
	_, err := mlkem.NewEncapsulationKey768(p.EncKEM)
	return err == nil
}

// Verify checks a hybrid signature made by this device over a message
// built by one of this package's message constructors.
func (p DevicePub) Verify(msg []byte, sig HybridSig) bool { return p.Sign.verify(msg, sig) }

// Seal encrypts plaintext so that only this device can open it.
func (p DevicePub) Seal(plaintext []byte) (string, error) {
	x, err := ecdh.X25519().NewPublicKey(p.EncX)
	if err != nil {
		return "", ErrBadKey
	}
	k, err := mlkem.NewEncapsulationKey768(p.EncKEM)
	if err != nil {
		return "", ErrBadKey
	}
	return shared.HybridECIESEncrypt(x, k, plaintext)
}

// DeviceKey is the private per-identity device key.
type DeviceKey struct {
	signer *HybridSigner
	encX   *ecdh.PrivateKey
	encKEM *mlkem.DecapsulationKey768
}

// deviceKeySeedSize is the size of the serialized private device key.
const deviceKeySeedSize = 32 + mldsa65.SeedSize + 32 + mlkem.SeedSize

// GenerateDeviceKey creates a random device key.
func GenerateDeviceKey() (*DeviceKey, error) {
	seed := make([]byte, deviceKeySeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return DeviceKeyFromBytes(seed)
}

// DeviceKeyFromBytes rebuilds a device key from Bytes.
func DeviceKeyFromBytes(b []byte) (*DeviceKey, error) {
	if len(b) != deviceKeySeedSize {
		return nil, ErrBadKey
	}
	s, err := HybridSignerFromSeed(b[:32+mldsa65.SeedSize])
	if err != nil {
		return nil, err
	}
	off := 32 + mldsa65.SeedSize
	x, err := ecdh.X25519().NewPrivateKey(b[off : off+32])
	if err != nil {
		return nil, ErrBadKey
	}
	k, err := mlkem.NewDecapsulationKey768(b[off+32:])
	if err != nil {
		return nil, ErrBadKey
	}
	return &DeviceKey{signer: s, encX: x, encKEM: k}, nil
}

// Bytes serializes the private key, for the encrypted keystore only.
func (k *DeviceKey) Bytes() []byte {
	out := k.signer.Seed()
	out = append(out, k.encX.Bytes()...)
	return append(out, k.encKEM.Bytes()...)
}

// Public returns the public half.
func (k *DeviceKey) Public() DevicePub {
	return DevicePub{
		Sign:   k.signer.Public(),
		EncX:   k.encX.PublicKey().Bytes(),
		EncKEM: k.encKEM.EncapsulationKey().Bytes(),
	}
}

// ID returns the device's key ID.
func (k *DeviceKey) ID() KeyID { return k.Public().ID() }

// Signer returns the signing half.
func (k *DeviceKey) Signer() *HybridSigner { return k.signer }

// EncX25519 returns the X25519 private half of the encryption key.
func (k *DeviceKey) EncX25519() *ecdh.PrivateKey { return k.encX }

// Open decrypts what DevicePub.Seal encrypted for this device.
func (k *DeviceKey) Open(sealed string) ([]byte, error) {
	return shared.HybridECIESDecrypt(k.encX, k.encKEM, sealed)
}

func hashOf(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
