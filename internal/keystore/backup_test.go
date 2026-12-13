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

package keystore_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"neutrino/internal/transport"
	"strings"
	"testing"

	"neutrino/internal/keystore"

	bip39 "github.com/tyler-smith/go-bip39"
)

// addManyContacts adds n contacts with a random IdentityPub (32
// high-entropy bytes, not compressible), used to deliberately exceed a
// single QR's threshold (2953 bytes) and exercise the
// ChunkBlob/AssembleQRMulti paths.
func addManyContacts(t *testing.T, ks *keystore.Keystore, n int) {
	t.Helper()
	for i := range n {
		pub := make([]byte, 32)
		if _, err := rand.Read(pub); err != nil {
			t.Fatal(err)
		}
		ks.AddContact(keystore.Contact{
			Username:    fmt.Sprintf("user-%d-%x", i, pub[:6]),
			IdentityPub: pub,
		})
	}
}

// ── Mnemonic / SeedFromMnemonic ──────────────────────────────────────────────

func TestMnemonicRoundtrip(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 24 {
		t.Fatalf("Mnemonic: want 24 words, got %d", len(words))
	}

	seed, err := keystore.SeedFromMnemonic(words)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), ks.IdentityPubKey()) {
		t.Fatal("SeedFromMnemonic: the seed doesn't rebuild the identity key")
	}
}

func TestMnemonicInvalidIdentityKey(t *testing.T) {
	ks := &keystore.Keystore{}
	if _, err := ks.Mnemonic(); err == nil {
		t.Fatal("Mnemonic: IdentityKey missing but no error")
	}
}

func TestSeedFromMnemonicInvalidWord(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	words[0] = "notavalidword"
	if _, err := keystore.SeedFromMnemonic(words); err == nil {
		t.Fatal("SeedFromMnemonic: word outside the wordlist accepted")
	}
}

func TestSeedFromMnemonicWrongWordCount(t *testing.T) {
	entropy := make([]byte, 16) // 128 bits → 12 words, not the expected 24 (a 32-byte seed)
	if _, err := rand.Read(entropy); err != nil {
		t.Fatal(err)
	}
	m, err := bip39.NewMnemonic(entropy)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(m)
	if _, err := keystore.SeedFromMnemonic(words); err == nil {
		t.Fatal("SeedFromMnemonic: 12-word mnemonic (16-byte seed) accepted")
	}
}

// ── ExportBackupFile / ImportFromBackupFile ──────────────────────────────────

func TestExportImportBackupFileRoundtrip(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 32)
	rand.Read(pub)
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: pub})

	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	data, err := keystore.ExportBackupFileForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("NTRINO01")) {
		t.Fatal("ExportBackupFile: magic NTRINO01 missing")
	}

	got, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "alice" {
		t.Errorf("Username: want 'alice', got %q", got.Username)
	}
	if len(got.Contacts) != 1 || got.Contacts[0].Username != "bob" {
		t.Fatalf("unexpected Contacts: %+v", got.Contacts)
	}
	if !bytes.Equal(got.IdentityPubKey(), ks.IdentityPubKey()) {
		t.Error("ImportFromBackupFile: IdentityKey doesn't match after the roundtrip")
	}
}

// TestImportFromBackupFileGeneratesFreshDeviceID verifies that a
// restore from 24 words + file is the birth of an ADDITIONAL device,
// it must receive its own DeviceID/DevicePriv, never clone the
// backup's origin device's one (otherwise two devices would end up
// sharing the same device identity and colliding on the same derived
// network address).
func TestImportFromBackupFileGeneratesFreshDeviceID(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	if ks.AdditionalDevice {
		t.Fatal("New(): AdditionalDevice must be false (D1)")
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	data, err := keystore.ExportBackupFileForTest(ks)
	if err != nil {
		t.Fatal(err)
	}

	got, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if !got.AdditionalDevice {
		t.Error("ImportFromBackupFile: AdditionalDevice must be true (additional device)")
	}
	if len(got.DeviceID) != 16 {
		t.Fatalf("ImportFromBackupFile: want a 16-byte DeviceID, got %d", len(got.DeviceID))
	}
	if bytes.Equal(got.DeviceID, ks.DeviceID) {
		t.Error("ImportFromBackupFile: DeviceID cloned from the source device, want a new one")
	}
	if bytes.Equal(got.DevicePriv, ks.DevicePriv) {
		t.Error("ImportFromBackupFile: DevicePriv cloned from the source device, want a new one")
	}
	// The root IdentityKey instead stays the same (same identity, by design).
	if !bytes.Equal(got.IdentityPubKey(), ks.IdentityPubKey()) {
		t.Error("ImportFromBackupFile: IdentityKey must not change, it stays the same identity")
	}
	// The additional device publishes at its own address, from its own
	// device key, never the origin's.
	got.SetNetKind(transport.KindTor)
	ks.SetNetKind(transport.KindTor)
	if got.OwnAddress() == "" || got.OwnAddress() == ks.OwnAddress() {
		t.Error("an additional device and its origin must not share the same network address")
	}
}

// TestImportFromBackupFileClearsTrust verifies that an additional device
// does not inherit the trust state reached by the origin device: whoever
// holds the backup file (legitimate or stolen) verifies every contact
// again.
func TestImportFromBackupFileClearsTrust(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	contactPub := make([]byte, 32)
	if _, err := rand.Read(contactPub); err != nil {
		t.Fatal(err)
	}
	ks.AddContact(keystore.Contact{
		Username:       "bob",
		IdentityPub:    contactPub,
		Verified:       true,
		IntroducedBy:   "carol",
		KnownDevicePub: []byte("known-device-pub-material-12345"),
	})
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	data, err := keystore.ExportBackupFileForTest(ks)
	if err != nil {
		t.Fatal(err)
	}

	got, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Contacts) != 1 {
		t.Fatalf("want 1 contact, got %d", len(got.Contacts))
	}
	c := got.Contacts[0]
	if c.Verified {
		t.Error("Verified must go back to false, it has to be earned again on this device")
	}
	if len(c.KnownDevicePub) != 0 {
		t.Error("KnownDevicePub not cleared")
	}
	// The contact's identity/provenance fields remain intact.
	if c.Username != "bob" || !bytes.Equal(c.IdentityPub, contactPub) {
		t.Error("contact identity altered by the clearing")
	}
	if c.IntroducedBy != "carol" {
		t.Error("IntroducedBy must not be touched by clearing the trust state")
	}
}

func TestImportFromBackupFileWrongWords(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	data, err := keystore.ExportBackupFileForTest(ks)
	if err != nil {
		t.Fatal(err)
	}

	otherKs, err := keystore.New("mallory")
	if err != nil {
		t.Fatal(err)
	}
	otherWords, err := otherKs.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := keystore.ImportFromBackupFile(otherWords, data); err == nil {
		t.Fatal("ImportFromBackupFile: words of another identity accepted")
	}
}

func TestImportFromBackupFileUnrecognizedFormat(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte("BADMAGIC"), make([]byte, 20)...)
	if _, err := keystore.ImportFromBackupFile(words, bad); err == nil {
		t.Fatal("ImportFromBackupFile: unknown magic accepted")
	}
}

func TestImportFromBackupFileTooShort(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keystore.ImportFromBackupFile(words, []byte("too short")); err == nil {
		t.Fatal("ImportFromBackupFile: too-short data accepted")
	}
}

// ── ImportFromMnemonic ───────────────────────────────────────────────────────

func TestImportFromMnemonicRoundtrip(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	got, err := keystore.ImportFromMnemonic(words, "alice-restored")
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "alice-restored" {
		t.Errorf("Username: want 'alice-restored', got %q", got.Username)
	}
	if !bytes.Equal(got.IdentityPubKey(), ks.IdentityPubKey()) {
		t.Error("ImportFromMnemonic: IdentityKey doesn't match the original")
	}
	if len(got.Contacts) != 0 {
		t.Error("ImportFromMnemonic: must not restore the contacts (that requires ImportFromBackupFile)")
	}
	if got.MLDSAPubBytes() == nil || got.MLKEMPubBytes() == nil {
		t.Error("ImportFromMnemonic: ML-DSA-65 or ML-KEM-768 key missing")
	}
	if len(got.DeviceID) == 0 || got.DevicePrivKey() == nil {
		t.Error("ImportFromMnemonic: device identity missing")
	}
}

// ── NTRINO02 payload / NTR3 chunks / AssembleQRMulti ─────────────────────────

func TestExportQRPayloadRoundtrip(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	data, err := keystore.ExportQRPayloadForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("NTRINO02")) {
		t.Fatal("NTRINO02 magic missing")
	}

	got, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "alice" {
		t.Errorf("Username: want 'alice', got %q", got.Username)
	}
	if !bytes.Equal(got.IdentityPubKey(), ks.IdentityPubKey()) {
		t.Error("ImportFromBackupFile on a QR export: IdentityKey doesn't match")
	}
}

func TestExportQRMultiAndAssemble(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks, 150)

	chunks, err := keystore.ExportQRMultiForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Fatalf("ChunkBlob: want more than one chunk, got %d", len(chunks))
	}

	assembled, err := keystore.AssembleQRMulti(chunks)
	if err != nil {
		t.Fatal(err)
	}

	got, err := keystore.ImportFromBackupFile(words, assembled)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Contacts) != 150 {
		t.Fatalf("Contacts after reassembly: want 150, got %d", len(got.Contacts))
	}
}

func TestAssembleQRMultiOutOfOrder(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks, 150)

	chunks, err := keystore.ExportQRMultiForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 3 {
		t.Skip("at least 3 chunks are needed for a meaningful reordering test")
	}

	reversed := make([][]byte, len(chunks))
	for i, c := range chunks {
		reversed[len(chunks)-1-i] = c
	}

	assembled, err := keystore.AssembleQRMulti(reversed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := keystore.ImportFromBackupFile(words, assembled)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Contacts) != 150 {
		t.Fatalf("Contacts after out-of-order reassembly: want 150, got %d", len(got.Contacts))
	}
}

func TestAssembleQRMultiNoChunks(t *testing.T) {
	if _, err := keystore.AssembleQRMulti(nil); err == nil {
		t.Fatal("AssembleQRMulti: no chunk given but no error")
	}
}

func TestAssembleQRMultiBadMagic(t *testing.T) {
	bad := [][]byte{[]byte("XXXX0100001122")}
	if _, err := keystore.AssembleQRMulti(bad); err == nil {
		t.Fatal("AssembleQRMulti: wrong magic accepted")
	}
}

func TestAssembleQRMultiCountMismatch(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks, 150)
	chunks, err := keystore.ExportQRMultiForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Skip("at least 2 chunks are needed")
	}
	if _, err := keystore.AssembleQRMulti(chunks[:len(chunks)-1]); err == nil {
		t.Fatal("AssembleQRMulti: chunk missing from the declared total not detected")
	}
}

func TestAssembleQRMultiDifferentSessionsRejected(t *testing.T) {
	ks1, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks1, 200)
	chunks1, err := keystore.ExportQRMultiForTest(ks1)
	if err != nil {
		t.Fatal(err)
	}

	ks2, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks2, 200)
	chunks2, err := keystore.ExportQRMultiForTest(ks2)
	if err != nil {
		t.Fatal(err)
	}

	if len(chunks1) != len(chunks2) || len(chunks1) < 2 {
		t.Skip("the two sessions didn't produce the same number of chunks in this run")
	}

	mixed := make([][]byte, len(chunks1))
	copy(mixed, chunks1)
	mixed[len(mixed)-1] = chunks2[len(chunks2)-1]

	if _, err := keystore.AssembleQRMulti(mixed); err == nil {
		t.Fatal("AssembleQRMulti: chunks from different sessions mixed without error")
	}
}

// TestAssembleQRMultiDifferentTotalRejected verifies that
// AssembleQRMulti checks that every chunk declares the same total, not
// just the same session_id: the total field of every OTHER chunk (byte
// 5 of the header, present on each one) must be compared against
// chunks[0]'s, not just used to size the output and validate "part". A
// single corrupted byte there must not go unnoticed, with the error
// surfacing only indirectly later (AES-GCM on the badly concatenated
// result).
func TestAssembleQRMultiDifferentTotalRejected(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	addManyContacts(t, ks, 200)
	chunks, err := keystore.ExportQRMultiForTest(ks)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Skip("the export didn't produce enough chunks in this run")
	}

	tampered := make([][]byte, len(chunks))
	copy(tampered, chunks)
	corrupted := append([]byte(nil), chunks[1]...)
	corrupted[5]++ // byte 5 = total declared by THIS chunk
	tampered[1] = corrupted

	if _, err := keystore.AssembleQRMulti(tampered); err == nil {
		t.Fatal("AssembleQRMulti: chunk with a total different from the others accepted without error")
	}
}

// ── ExportSync / ImportSync / ExportSyncQR(Multi) ────────────────────────────

// ── Sibling revocation pool ──────────────────────────────────────────────────
