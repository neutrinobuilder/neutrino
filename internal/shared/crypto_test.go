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

package shared

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// ── Encrypt / Decrypt (AES-256-GCM) ──────────────────────────────────────────

func TestEncryptDecryptRoundtrip(t *testing.T) {
	key, _ := RandomBytes(32)
	plaintext := []byte("test plaintext message")
	aad := []byte("test-aad")

	encoded, err := Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(key, encoded, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt: want %q, got %q", plaintext, got)
	}
}

func TestEncryptDecryptNilAAD(t *testing.T) {
	key, _ := RandomBytes(32)
	plaintext := []byte("no aad")

	encoded, err := Encrypt(key, plaintext, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(key, encoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt: want %q, got %q", plaintext, got)
	}
}

func TestEncryptNonceUniqueness(t *testing.T) {
	key, _ := RandomBytes(32)
	plaintext := []byte("same message")

	a, err := Encrypt(key, plaintext, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(key, plaintext, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("Encrypt: two encryptions of the same message produce the same output (nonce reused?)")
	}
}

func TestDecryptAADMismatch(t *testing.T) {
	key, _ := RandomBytes(32)
	encoded, err := Encrypt(key, []byte("payload"), []byte("right-aad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(key, encoded, []byte("wrong-aad")); err == nil {
		t.Fatal("Decrypt: wrong aad accepted")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key, _ := RandomBytes(32)
	otherKey, _ := RandomBytes(32)
	encoded, err := Encrypt(key, []byte("payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(otherKey, encoded, nil); err == nil {
		t.Fatal("Decrypt: wrong key accepted")
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	key, _ := RandomBytes(32)
	encoded, err := Encrypt(key, []byte("intact payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(encoded)
	// alter the last valid base64 character to corrupt the GCM tag.
	tampered[len(tampered)-2] ^= 0x01
	if _, err := Decrypt(key, string(tampered), nil); err == nil {
		t.Fatal("Decrypt: tampered ciphertext accepted")
	}
}

func TestDecryptTooShort(t *testing.T) {
	key, _ := RandomBytes(32)
	if _, err := Decrypt(key, "AAAA", nil); err == nil {
		t.Fatal("Decrypt: too-short ciphertext accepted")
	}
}

func TestDecryptInvalidBase64(t *testing.T) {
	key, _ := RandomBytes(32)
	if _, err := Decrypt(key, "non-e-base64!!!", nil); err == nil {
		t.Fatal("Decrypt: invalid base64 accepted")
	}
}

// ── ECIES (X25519 + AES-256-GCM) ─────────────────────────────────────────────

// ── HybridECIES (X25519 + ML-KEM-768 + AES-256-GCM) ──────────────────────────
// Peer-to-peer delivery of sender_key, same mlkemSS‖dhSecret combiner as
// DeriveSessionKey.

func TestHybridECIESRoundtrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlkemDK, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("secret sender_key for the recipient")

	encoded, err := HybridECIESEncrypt(priv.PublicKey(), mlkemDK.EncapsulationKey(), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := HybridECIESDecrypt(priv, mlkemDK, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("HybridECIESDecrypt: want %q, got %q", plaintext, got)
	}
}

func TestHybridECIESWrongX25519Recipient(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	otherPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mlkemDK, _ := mlkem.GenerateKey768()

	encoded, err := HybridECIESEncrypt(priv.PublicKey(), mlkemDK.EncapsulationKey(), []byte("secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HybridECIESDecrypt(otherPriv, mlkemDK, encoded); err == nil {
		t.Fatal("HybridECIESDecrypt: wrong X25519 private key accepted")
	}
}

func TestHybridECIESWrongMLKEMRecipient(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mlkemDK, _ := mlkem.GenerateKey768()
	otherMLKEMDK, _ := mlkem.GenerateKey768()

	encoded, err := HybridECIESEncrypt(priv.PublicKey(), mlkemDK.EncapsulationKey(), []byte("secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HybridECIESDecrypt(priv, otherMLKEMDK, encoded); err == nil {
		t.Fatal("HybridECIESDecrypt: wrong ML-KEM private key accepted, the hybrid secret doesn't really depend on both components")
	}
}

func TestHybridECIESTamperedPayload(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mlkemDK, _ := mlkem.GenerateKey768()
	encoded, err := HybridECIESEncrypt(priv.PublicKey(), mlkemDK.EncapsulationKey(), []byte("secrets"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(encoded)
	tampered[len(tampered)-2] ^= 0x01
	if _, err := HybridECIESDecrypt(priv, mlkemDK, string(tampered)); err == nil {
		t.Fatal("HybridECIESDecrypt: tampered payload accepted")
	}
}

func TestHybridECIESPayloadTooShort(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mlkemDK, _ := mlkem.GenerateKey768()
	if _, err := HybridECIESDecrypt(priv, mlkemDK, "AAAA"); err == nil {
		t.Fatal("HybridECIESDecrypt: too-short payload accepted")
	}
}

// ── RandomBytes ───────────────────────────────────────────────────────────────

func TestRandomBytes(t *testing.T) {
	a, err := RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 {
		t.Fatalf("want length 32, got %d", len(a))
	}
	b, err := RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("RandomBytes: two calls produce the same output")
	}
}

// ── Ed25519 <-> X25519 ────────────────────────────────────────────────────────

// TestEd25519X25519ConversionECDH verifies that the Edwards→Montgomery
// birational map preserves the DH structure: two Ed25519 keys converted to
// X25519 must still agree on a shared secret via standard ECDH, in both
// directions.
func TestEd25519X25519ConversionECDH(t *testing.T) {
	aliceEdPub, aliceEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobEdPub, bobEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	aliceXPriv, err := Ed25519PrivToX25519(aliceEdPriv)
	if err != nil {
		t.Fatal(err)
	}
	bobXPriv, err := Ed25519PrivToX25519(bobEdPriv)
	if err != nil {
		t.Fatal(err)
	}
	bobXPub, err := Ed25519PubToX25519(bobEdPub)
	if err != nil {
		t.Fatal(err)
	}
	aliceXPub, err := Ed25519PubToX25519(aliceEdPub)
	if err != nil {
		t.Fatal(err)
	}

	// the X25519 pubkey derived from Alice's privkey must match the one
	// obtained by directly converting her Ed25519 pubkey.
	if !bytes.Equal(aliceXPriv.PublicKey().Bytes(), aliceXPub.Bytes()) {
		t.Fatal("Ed25519PrivToX25519/Ed25519PubToX25519: inconsistent derived pubkeys for the same identity")
	}

	sharedA, err := aliceXPriv.ECDH(bobXPub)
	if err != nil {
		t.Fatal(err)
	}
	sharedB, err := bobXPriv.ECDH(aliceXPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedA, sharedB) {
		t.Fatal("ECDH on converted keys: the two parties get different secrets")
	}
}

func TestEd25519PubToX25519InvalidLength(t *testing.T) {
	if _, err := Ed25519PubToX25519([]byte{1, 2, 3}); err == nil {
		t.Fatal("Ed25519PubToX25519: invalid length accepted")
	}
}

func TestEd25519PrivToX25519InvalidLength(t *testing.T) {
	if _, err := Ed25519PrivToX25519([]byte{1, 2, 3}); err == nil {
		t.Fatal("Ed25519PrivToX25519: invalid length accepted")
	}
}

// ── rel_key_rotate cross-certification ────────────────────────────────────────

// ── rel_key_rotate ML-DSA-65 cross-certification ──────────────────────────────

func newTestMLDSASeed(t *testing.T) (seed []byte, pubBytes []byte) {
	t.Helper()
	seed = make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	pub, _ := mldsa65.NewKeyFromSeed(&s)
	return seed, pub.Bytes()
}

// ── remote_nuke ────────────────────────────────────────────────────────────────

// ── RemoteNuke ML-DSA-65 (hybrid PQC network identity) ────────────────────────
// Here the risk covered is more concrete than the other two parallel
// signatures: a remote_nuke command forged with a broken Ed25519 would
// destroy a real device, not just compromise a certification.

// ── Safety code ───────────────────────────────────────────────────────────────

func TestSafetyCodeSymmetric(t *testing.T) {
	aPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bPub, _, _ := ed25519.GenerateKey(rand.Reader)

	codeAB := SafetyCode(aPub, bPub)
	codeBA := SafetyCode(bPub, aPub)
	if codeAB != codeBA {
		t.Fatalf("SafetyCode: not symmetric, %q vs %q", codeAB, codeBA)
	}
}

func TestSafetyCodeFormat(t *testing.T) {
	aPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bPub, _, _ := ed25519.GenerateKey(rand.Reader)
	code := SafetyCode(aPub, bPub)

	groups := strings.Split(code, " ")
	if len(groups) != 5 {
		t.Fatalf("SafetyCode: want 5 groups, got %d (%q)", len(groups), code)
	}
	for _, g := range groups {
		if len(g) != 8 {
			t.Errorf("SafetyCode: group %q of unexpected length %d", g, len(g))
		}
	}
	if len(code) != 44 { // 5*8 characters + 4 spaces
		t.Errorf("SafetyCode: want total length 44, got %d", len(code))
	}
}

func TestSafetyCodeDifferentForDifferentKeys(t *testing.T) {
	aPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cPub, _, _ := ed25519.GenerateKey(rand.Reader)

	if SafetyCode(aPub, bPub) == SafetyCode(aPub, cPub) {
		t.Fatal("SafetyCode: different key pairs produce the same code")
	}
}

// ── Symmetric ratchet (chain key) ────────────────────────────────────────────

func TestInitChainKeyDeterministic(t *testing.T) {
	senderKey, _ := RandomBytes(32)
	k1 := InitChainKey(senderKey)
	k2 := InitChainKey(senderKey)
	if !bytes.Equal(k1, k2) {
		t.Fatal("InitChainKey: not deterministic for the same senderKey")
	}
	if len(k1) != 32 {
		t.Fatalf("want length 32, got %d", len(k1))
	}
}

func TestDeriveChainStepAdvances(t *testing.T) {
	senderKey, _ := RandomBytes(32)
	chainKey := InitChainKey(senderKey)

	msgKey, nextChainKey := DeriveChainStep(chainKey)
	if bytes.Equal(msgKey, chainKey) {
		t.Error("DeriveChainStep: msgKey equal to chainKey")
	}
	if bytes.Equal(nextChainKey, chainKey) {
		t.Error("DeriveChainStep: nextChainKey equal to chainKey")
	}
	if bytes.Equal(msgKey, nextChainKey) {
		t.Error("DeriveChainStep: msgKey equal to nextChainKey")
	}

	// deterministic for the same input chainKey.
	msgKey2, nextChainKey2 := DeriveChainStep(chainKey)
	if !bytes.Equal(msgKey, msgKey2) || !bytes.Equal(nextChainKey, nextChainKey2) {
		t.Error("DeriveChainStep: not deterministic for the same chainKey")
	}

	// the next step must differ from the current one (advancing chain).
	_, nextChainKey3 := DeriveChainStep(nextChainKey)
	if bytes.Equal(nextChainKey3, nextChainKey) {
		t.Error("DeriveChainStep: two consecutive steps produce the same chain key")
	}
}

func TestDeriveChainStepDHMsgKeyMatchesNonDH(t *testing.T) {
	senderKey, _ := RandomBytes(32)
	chainKey := InitChainKey(senderKey)
	dhShared, _ := RandomBytes(32)

	msgKey, _ := DeriveChainStep(chainKey)
	msgKeyDH, nextChainKeyDH := DeriveChainStepDH(chainKey, dhShared)

	// by design msgKey doesn't depend on the DH (see comment in DeriveChainStepDH).
	if !bytes.Equal(msgKey, msgKeyDH) {
		t.Fatal("DeriveChainStepDH: msgKey diverges from DeriveChainStep for the same chainKey")
	}

	_, nextChainKeyPlain := DeriveChainStep(chainKey)
	if bytes.Equal(nextChainKeyDH, nextChainKeyPlain) {
		t.Fatal("DeriveChainStepDH: nextChainKey doesn't depend on the DH secret")
	}
}

func TestDeriveChainStepDHDependsOnSharedSecret(t *testing.T) {
	senderKey, _ := RandomBytes(32)
	chainKey := InitChainKey(senderKey)
	dhA, _ := RandomBytes(32)
	dhB, _ := RandomBytes(32)

	_, nextA := DeriveChainStepDH(chainKey, dhA)
	_, nextB := DeriveChainStepDH(chainKey, dhB)
	if bytes.Equal(nextA, nextB) {
		t.Fatal("DeriveChainStepDH: different DH secrets produce the same nextChainKey")
	}
}

// ── Derived identifiers ────────────────────────────────────────────────────────

func TestDeriveKeyIDStableAndDistinct(t *testing.T) {
	k1, _ := RandomBytes(32)
	k2, _ := RandomBytes(32)

	id1a, id1b := DeriveKeyID(k1), DeriveKeyID(k1)
	if id1a != id1b {
		t.Fatal("DeriveKeyID: not deterministic")
	}
	if DeriveKeyID(k1) == DeriveKeyID(k2) {
		t.Fatal("DeriveKeyID: different senderKeys produce the same ID")
	}
	if len(DeriveKeyID(k1)) != 8 {
		t.Fatalf("DeriveKeyID: want length 8, got %d", len(DeriveKeyID(k1)))
	}
}

func TestEphIDStableAndDistinct(t *testing.T) {
	p1, _ := RandomBytes(32)
	p2, _ := RandomBytes(32)

	eph1a, eph1b := EphID(p1), EphID(p1)
	if eph1a != eph1b {
		t.Fatal("EphID: not deterministic")
	}
	if EphID(p1) == EphID(p2) {
		t.Fatal("EphID: different pubkeys produce the same ID")
	}
	if len(EphID(p1)) != 8 {
		t.Fatalf("EphID: want length 8, got %d", len(EphID(p1)))
	}
}

// ── Onion address / room ID ───────────────────────────────────────────────────

func TestOnionAddressFromPubFormat(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	addr := OnionAddressFromPub(pub)
	if !strings.HasSuffix(addr, ".onion") {
		t.Fatalf("OnionAddressFromPub: missing the .onion suffix: %q", addr)
	}
	if addr != strings.ToLower(addr) {
		t.Error("OnionAddressFromPub: contains uppercase letters")
	}
}

func TestOnionAddressDeterministic(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	addr1, addr2 := OnionAddressFromPub(pub), OnionAddressFromPub(pub)
	if addr1 != addr2 {
		t.Fatal("OnionAddressFromPub: not deterministic")
	}
}
