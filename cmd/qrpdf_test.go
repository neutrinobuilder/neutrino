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

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"neutrino/internal/client/tui"
	"neutrino/internal/qrscan"
)

// testIdentityKeys returns a random identity public key and PQC
// companions of the real sizes.
func testIdentityKeys(t *testing.T) (ed25519.PublicKey, []byte, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlkem := make([]byte, 1184)
	mldsa := make([]byte, 1952)
	if _, err := rand.Read(mlkem); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(mldsa); err != nil {
		t.Fatal(err)
	}
	return pub, mlkem, mldsa
}

// TestIdentityQRFilesPDF verifies the PDF choice returns a single valid
// PDF, built in memory.
func TestIdentityQRFilesPDF(t *testing.T) {
	pub, mlkem, mldsa := testIdentityKeys(t)
	files, err := identityQRFiles("testuser", pub, mlkem, mldsa, tui.ShowQRFormatPDF)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Suffix != ".pdf" {
		t.Fatalf("expected one .pdf file, got %d", len(files))
	}
	if !bytes.HasPrefix(files[0].Data, []byte("%PDF-")) {
		t.Fatalf("not a valid PDF header: %q", files[0].Data[:min(5, len(files[0].Data))])
	}
}

// TestIdentityQRFilesTXT verifies the TXT choice returns the plain URI.
func TestIdentityQRFilesTXT(t *testing.T) {
	pub, mlkem, mldsa := testIdentityKeys(t)
	files, err := identityQRFiles("bob", pub, mlkem, mldsa, tui.ShowQRFormatTXT)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Suffix != ".txt" {
		t.Fatalf("expected one .txt file, got %d", len(files))
	}
	want := identityQRContent("bob", pub, mlkem, mldsa)
	if string(files[0].Data) != want || !strings.HasPrefix(want, "nu://") {
		t.Fatalf("unexpected .txt content: %q", files[0].Data)
	}
}

// TestIdentityQRFilesUnknownFormat verifies an unknown format is refused.
func TestIdentityQRFilesUnknownFormat(t *testing.T) {
	pub, mlkem, mldsa := testIdentityKeys(t)
	if _, err := identityQRFiles("bob", pub, mlkem, mldsa, "gif"); err == nil {
		t.Fatal("expected an error for an unknown format")
	}
}

// decodePNGParts decodes every PNG part of files, failing on the first
// part that does not decode.
func decodePNGParts(t *testing.T, label string, files []tui.SavedFile) {
	t.Helper()
	if len(files) < 2 {
		t.Fatalf("%s: expected a multi-part QR, got %d parts", label, len(files))
	}
	for i, f := range files {
		if want := fmt.Sprintf("-part%d.png", i+1); f.Suffix != want {
			t.Fatalf("%s: part %d suffix %q, want %q", label, i+1, f.Suffix, want)
		}
		text, err := qrscan.DecodeQRImage(bytes.NewReader(f.Data))
		if err != nil {
			t.Fatalf("%s, part %d: decode failed: %v", label, i+1, err)
		}
		if text == "" {
			t.Fatalf("%s, part %d: decoded empty text", label, i+1)
		}
	}
}

// TestQRPartsDecodeRoundTripManyIdentities regenerates and decodes
// several full identities (both PQC keys, near-maximum QR version,
// well over 150 modules per part) back to back. A single identity isn't
// a reliable check here: measured directly, gozxing
// (internal/qrscan) fails to decode roughly 1 in 10 otherwise-valid
// renders at this density purely from a content/version-dependent
// detection limitation, a single random sample has too high a chance of
// landing on a part that happens to decode fine either way.
// qrscan.EncodeVerified handles this: it decodes its own render back
// before returning, stepping to the next QR version until one verifies.
// Enough identities that, without EncodeVerified, at least one failure
// would be expected with very high probability.
func TestQRPartsDecodeRoundTripManyIdentities(t *testing.T) {
	for i := range 15 {
		pub, mlkem, mldsa := testIdentityKeys(t)
		files, err := identityQRFiles(fmt.Sprintf("user%d", i), pub, mlkem, mldsa, tui.ShowQRFormatPNG)
		if err != nil {
			t.Fatal(err)
		}
		decodePNGParts(t, fmt.Sprintf("identity %d", i), files)
	}
}

// TestQRPartsDecodeRoundTripAtMaxVersion verifies the PNG parts of a
// full identity (both PQC keys, around QR version 37-40, well over 170
// modules) decode back: parts are rendered at an exact pixels-per-module
// size (qrscan.PixelsPerModule) instead of a fixed total image size,
// which divides unevenly across that many modules.
func TestQRPartsDecodeRoundTripAtMaxVersion(t *testing.T) {
	pub, mlkem, mldsa := testIdentityKeys(t)
	files, err := identityQRFiles("carol", pub, mlkem, mldsa, tui.ShowQRFormatPNG)
	if err != nil {
		t.Fatal(err)
	}
	decodePNGParts(t, "carol", files)
}
