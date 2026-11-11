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

package devchan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

const (
	updateInfo = "neutrino-identity-update-v1"
	blobLabel  = "neutrino-sibling-blob-v2"
	ackLabel   = "neutrino-sibling-ack-v2"

	// minBucket is the smallest padded plaintext size of an update;
	// larger ones take the next power of two.
	minBucket = 256

	nonceLen = 12
)

// padPayload prefixes payload with its 4-byte big-endian length and
// fills it with zeros up to its bucket, the smallest power of two not
// below minBucket that holds both.
func padPayload(payload []byte) []byte {
	size := minBucket
	for size < 4+len(payload) {
		size *= 2
	}
	out := make([]byte, size)
	binary.BigEndian.PutUint32(out, uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// unpadPayload reverses padPayload.
func unpadPayload(padded []byte) ([]byte, bool) {
	if len(padded) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(padded)
	if uint64(n) > uint64(len(padded)-4) {
		return nil, false
	}
	return padded[4 : 4+n], true
}

// Blob is one identity update of the sibling network, the same for
// every sibling, relayed from device to device. Content is the update
// sealed under a key derived from the identity's root (SealUpdate), or
// random bytes of the same shape: only a device hosting that identity
// tells them apart. Sig and SigMLDSA, by the emitter's device key,
// cover every field but Chain, which each device extends with its own
// DeviceID before relaying.
type Blob struct {
	EmitterID []byte    `json:"emitter_id"`
	Counter   uint64    `json:"counter"`
	Ts        time.Time `json:"ts"`
	Content   []byte    `json:"content"`
	Sig       []byte    `json:"sig"`
	SigMLDSA  []byte    `json:"sig_mldsa"`
	Chain     [][]byte  `json:"chain,omitempty"`
}

// Ack confirms that AckerID received the blob EmitterID/Counter, signed
// by the acker's device key. Its shape never depends on what the acker
// did with the blob.
type Ack struct {
	EmitterID []byte `json:"emitter_id"`
	Counter   uint64 `json:"counter"`
	AckerID   []byte `json:"acker_id"`
	Sig       []byte `json:"sig"`
	SigMLDSA  []byte `json:"sig_mldsa"`
}

// ID returns the identifier of b: emitter DeviceID and counter.
func (b Blob) ID() []byte {
	return blobID(b.EmitterID, b.Counter)
}

func blobID(emitterID []byte, counter uint64) []byte {
	out := append([]byte(nil), emitterID...)
	return binary.BigEndian.AppendUint64(out, counter)
}

// SameBlob reports whether a and b identify the same blob.
func SameBlob(a, b Blob) bool {
	return a.Counter == b.Counter && bytes.Equal(a.EmitterID, b.EmitterID)
}

// InChain reports whether id already appears in b's chain.
func (b Blob) InChain(id []byte) bool {
	for _, c := range b.Chain {
		if bytes.Equal(c, id) {
			return true
		}
	}
	return false
}

func updateAEAD(rootSeed []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, rootSeed, nil, updateInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealUpdate encrypts payload, padded to its bucket (padPayload), with
// AES-256-GCM under HKDF-SHA256(rootSeed), bound to the blob
// emitterID/counter it will travel in. Layout: nonce(12) ‖ ciphertext.
func SealUpdate(rootSeed, emitterID []byte, counter uint64, payload []byte) ([]byte, error) {
	aead, err := updateAEAD(rootSeed)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, padPayload(payload), blobID(emitterID, counter)), nil
}

// OpenUpdate decrypts b's content under rootSeed; ok is false if b is
// not an update of that identity.
func OpenUpdate(rootSeed []byte, b Blob) ([]byte, bool) {
	if len(b.Content) < nonceLen {
		return nil, false
	}
	aead, err := updateAEAD(rootSeed)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, b.Content[:nonceLen], b.Content[nonceLen:], b.ID())
	if err != nil {
		return nil, false
	}
	return unpadPayload(plain)
}

// blobMsg is the message the emitter signs: every field of b but the
// signatures and the chain.
func blobMsg(b Blob) []byte {
	h := sha256.New()
	h.Write([]byte(blobLabel))
	writeLen(h, b.EmitterID)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], b.Counter)
	h.Write(n[:])
	writeLen(h, []byte(b.Ts.UTC().Format(time.RFC3339Nano)))
	writeLen(h, b.Content)
	return h.Sum(nil)
}

// NewBlob builds and signs blob counter of self carrying content. The
// chain starts with the emitter.
func NewBlob(self Self, counter uint64, content []byte) (Blob, error) {
	b := Blob{
		EmitterID: append([]byte(nil), self.DeviceID...),
		Counter:   counter,
		Ts:        time.Now().UTC(),
		Content:   content,
		Chain:     [][]byte{append([]byte(nil), self.DeviceID...)},
	}
	var err error
	b.Sig, b.SigMLDSA, err = signBoth(self, blobMsg(b))
	return b, err
}

// VerifyBlob checks both of b's signatures against the emitter's keys.
func VerifyBlob(b Blob, emitter Peer) bool {
	return bytes.Equal(b.EmitterID, emitter.DeviceID) && verifyBoth(emitter, blobMsg(b), b.Sig, b.SigMLDSA)
}

func ackMsg(a Ack) []byte {
	h := sha256.New()
	h.Write([]byte(ackLabel))
	writeLen(h, a.EmitterID)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], a.Counter)
	h.Write(n[:])
	writeLen(h, a.AckerID)
	return h.Sum(nil)
}

// NewAck builds self's acknowledgement of b.
func NewAck(self Self, b Blob) (Ack, error) {
	a := Ack{EmitterID: append([]byte(nil), b.EmitterID...), Counter: b.Counter, AckerID: append([]byte(nil), self.DeviceID...)}
	var err error
	a.Sig, a.SigMLDSA, err = signBoth(self, ackMsg(a))
	return a, err
}

// VerifyAck checks a's signatures against the acker's device keys and
// that it acknowledges b.
func VerifyAck(a Ack, b Blob, acker Peer) bool {
	return bytes.Equal(a.AckerID, acker.DeviceID) && bytes.Equal(a.EmitterID, b.EmitterID) && a.Counter == b.Counter &&
		verifyBoth(acker, ackMsg(a), a.Sig, a.SigMLDSA)
}
