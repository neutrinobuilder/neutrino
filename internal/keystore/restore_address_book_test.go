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
	"crypto/rand"
	"path/filepath"
	"slices"
	"testing"
)

func testDecoy(map[string]bool) Contact {
	pub := make([]byte, ed25519.PublicKeySize)
	rand.Read(pub)
	return Contact{Username: "decoy", IdentityPub: pub}
}

// newRestoreTestFile creates a file at path for real with a new decoy.
func newRestoreTestFile(t *testing.T, path string, real *Keystore) *UnlockedSlot {
	t.Helper()
	duress, err := New("decoy-identity")
	if err != nil {
		t.Fatal(err)
	}
	u, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// checkMirroredAddressBook verifies that every real contact has a decoy
// mirror, every empty row is in the growth pool and the decoy holds as
// many contacts as the real identity.
func checkMirroredAddressBook(t *testing.T, path string, u *UnlockedSlot, wantLive int) {
	t.Helper()
	ks := u.Identity
	live := 0
	for i, c := range ks.Contacts {
		empty := len(c.IdentityPub) == 0
		inPool := slices.Contains(ks.ContactPendingIdx.Pending, i)
		if empty != inPool {
			t.Fatalf("row %d: empty=%v, in the growth pool=%v", i, empty, inPool)
		}
		if empty {
			continue
		}
		live++
		if _, ok := ks.ContactMirrorDuressIdx[i]; !ok {
			t.Fatalf("contact %s (row %d) has no decoy mirror", c.Username, i)
		}
	}
	if live != wantLive {
		t.Fatalf("real contacts %d, want %d", live, wantLive)
	}
	d, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("duress unlock: ok=%v err=%v", ok, err)
	}
	decoys := 0
	for _, c := range d.Identity.Contacts {
		if len(c.IdentityPub) > 0 {
			decoys++
		}
	}
	if decoys != wantLive {
		t.Fatalf("decoy contacts %d, want %d", decoys, wantLive)
	}
	for _, dIdx := range ks.ContactMirrorDuressIdx {
		if dIdx >= len(d.Identity.Contacts) || len(d.Identity.Contacts[dIdx].IdentityPub) == 0 {
			t.Fatalf("mirror index %d points to no decoy contact", dIdx)
		}
	}
}

// TestRestoreRebuildsMirroredAddressBook: an identity with contacts,
// empty rows left by a deletion and decoy mirrors, restored from its
// backup into a new file, gets a row and a decoy mirror for every
// contact, and deleting a restored contact empties its mirror.
func TestRestoreRebuildsMirroredAddressBook(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "orig")
	real, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	orig := newRestoreTestFile(t, origPath, real)
	var pubs [][]byte
	for _, name := range []string{"bob", "carol", "dave"} {
		pub := make([]byte, ed25519.PublicKeySize)
		rand.Read(pub)
		pubs = append(pubs, pub)
		_, _, _, idx, ki, plain, err := orig.AddMirroredContacts([]Contact{{Username: name, IdentityPub: pub}}, testDecoy)
		if err != nil {
			t.Fatal(err)
		}
		if err := orig.SaveWithDuress(origPath, idx, ki, plain); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range orig.Identity.Contacts {
		if bytes.Equal(c.IdentityPub, pubs[1]) {
			idx, ki, plain, _, err := orig.EmptyMirroredContact(i)
			if err != nil {
				t.Fatal(err)
			}
			if err := orig.SaveWithDuress(origPath, idx, ki, plain); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkMirroredAddressBook(t, origPath, orig, 2)

	words, err := orig.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	data, err := orig.ExportBackupFile(nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(dir, "restored")
	contacts := restored.TakeLiveContacts()
	if len(contacts) != 2 {
		t.Fatalf("live contacts taken %d, want 2", len(contacts))
	}
	u := newRestoreTestFile(t, newPath, restored)
	if err := u.RestoreAddressBook(newPath, contacts, testDecoy); err != nil {
		t.Fatal(err)
	}
	checkMirroredAddressBook(t, newPath, u, 2)

	reopened, ok, err := LoadAndUnlock(newPath, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("reopen: ok=%v err=%v", ok, err)
	}
	checkMirroredAddressBook(t, newPath, reopened, 2)

	for i, c := range reopened.Identity.Contacts {
		if bytes.Equal(c.IdentityPub, pubs[0]) {
			idx, ki, plain, hadMirror, err := reopened.EmptyMirroredContact(i)
			if err != nil || !hadMirror {
				t.Fatalf("deleting a restored contact: hadMirror=%v err=%v", hadMirror, err)
			}
			if err := reopened.SaveWithDuress(newPath, idx, ki, plain); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkMirroredAddressBook(t, newPath, reopened, 1)
}
