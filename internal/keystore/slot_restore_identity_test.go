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
	"errors"
	"path/filepath"
	"testing"
)

// backupWithContacts returns the 24 words and the backup file of an
// identity holding the named contacts.
func backupWithContacts(t *testing.T, dir, name string, contacts ...string) ([]string, []byte) {
	t.Helper()
	path := filepath.Join(dir, name)
	ks, err := New(name)
	if err != nil {
		t.Fatal(err)
	}
	u := newRestoreTestFile(t, path, ks)
	for _, c := range contacts {
		pub := make([]byte, ed25519.PublicKeySize)
		rand.Read(pub)
		_, _, _, idx, ki, plain, err := u.AddMirroredContacts([]Contact{{Username: c, IdentityPub: pub}}, testDecoy)
		if err != nil {
			t.Fatal(err)
		}
		if err := u.SaveWithDuress(path, idx, ki, plain); err != nil {
			t.Fatal(err)
		}
	}
	words, err := u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	data, err := u.ExportBackupFile(nil)
	if err != nil {
		t.Fatal(err)
	}
	return words, data
}

func liveCount(ks *Keystore) int {
	n := 0
	for _, c := range ks.Contacts {
		if len(c.IdentityPub) > 0 {
			n++
		}
	}
	return n
}

// TestAddRestoredIdentity: an identity restored from its backup into a
// file that already hosts another one gets its own slot from the pool,
// the file's device and network, its address book with a decoy mirror
// per contact, and leaves the host identity untouched.
func TestAddRestoredIdentity(t *testing.T) {
	dir := t.TempDir()
	words, data := backupWithContacts(t, dir, "bob", "carol", "dave")

	path := filepath.Join(dir, "host")
	alice, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	u := newRestoreTestFile(t, path, alice)
	pub := make([]byte, ed25519.PublicKeySize)
	rand.Read(pub)
	_, _, _, idx, ki, plain, err := u.AddMirroredContacts([]Contact{{Username: "erin", IdentityPub: pub}}, testDecoy)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.SaveWithDuress(path, idx, ki, plain); err != nil {
		t.Fatal(err)
	}
	slots := len(u.Container.Slots)
	hostDevice := append([]byte(nil), u.Identity.DeviceID...)

	restored, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.AddRestoredIdentity(path, "real-secret", "net-secret", restored, testDecoy); err == nil {
		t.Fatal("a password that opens another slot must be refused")
	}
	if err := u.AddRestoredIdentity(path, "bob-secret", "wrong-net", restored, testDecoy); !errors.Is(err, ErrNetPassword) {
		t.Fatalf("wrong network password: %v, want ErrNetPassword", err)
	}
	if err := u.AddRestoredIdentity(path, "bob-secret", "net-secret", restored, testDecoy); err != nil {
		t.Fatalf("AddRestoredIdentity: %v", err)
	}

	bob, ok, err := LoadAndUnlock(path, "pf", "bob-secret")
	if err != nil || !ok {
		t.Fatalf("bob unlock: ok=%v err=%v", ok, err)
	}
	if bob.Identity.Username != "bob" || liveCount(bob.Identity) != 2 {
		t.Fatalf("bob: %s with %d contacts, want bob with 2", bob.Identity.Username, liveCount(bob.Identity))
	}
	for i, c := range bob.Identity.Contacts {
		if len(c.IdentityPub) > 0 {
			if _, ok := bob.Identity.ContactMirrorDuressIdx[i]; !ok {
				t.Fatalf("restored contact %s has no decoy mirror", c.Username)
			}
		}
	}
	if !bytes.Equal(bob.Identity.DeviceID, hostDevice) {
		t.Fatal("the restored identity must take this file's device")
	}
	if dv, _ := bob.Devices(); len(dv.SlotPool.Pending) == 0 || len(bob.Container.Slots) <= slots {
		t.Fatalf("%d slots from %d, pool %v: the restored identity must take a noise slot and grow the pool", len(bob.Container.Slots), slots, dv.SlotPool.Pending)
	}

	a, ok, err := LoadAndUnlock(path, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("alice unlock: ok=%v err=%v", ok, err)
	}
	if liveCount(a.Identity) != 1 {
		t.Fatalf("alice contacts %d, want 1", liveCount(a.Identity))
	}
	d, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("duress unlock: ok=%v err=%v", ok, err)
	}
	if liveCount(d.Identity) != 3 {
		t.Fatalf("decoy contacts %d, want 3 (one per real contact of alice and bob)", liveCount(d.Identity))
	}
}

// TestAddRestoredIdentityFromDecoy: after the decoy login destroyed the
// real identities, an identity restored from the decoy session gets its
// address book and mirrors, and the decoy session sees its own mirrors.
func TestAddRestoredIdentityFromDecoy(t *testing.T) {
	dir := t.TempDir()
	words, data := backupWithContacts(t, dir, "bob", "carol")

	path := filepath.Join(dir, "host")
	alice, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	newRestoreTestFile(t, path, alice)
	d, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("duress unlock: ok=%v err=%v", ok, err)
	}
	if err := d.ObliterateOtherSlotsAndWrite(path); err != nil {
		t.Fatal(err)
	}
	restored, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddRestoredIdentity(path, "bob-secret", "net-new", restored, testDecoy); err != nil {
		t.Fatalf("AddRestoredIdentity: %v", err)
	}
	if liveCount(d.Identity) != 1 {
		t.Fatalf("decoy session contacts %d, want 1", liveCount(d.Identity))
	}
	if err := d.SaveSlot(path); err != nil {
		t.Fatal(err)
	}
	bob, ok, err := LoadAndUnlock(path, "pf", "bob-secret")
	if err != nil || !ok {
		t.Fatalf("bob unlock: ok=%v err=%v", ok, err)
	}
	if liveCount(bob.Identity) != 1 {
		t.Fatalf("bob contacts %d, want 1", liveCount(bob.Identity))
	}
	d2, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("duress reopen: ok=%v err=%v", ok, err)
	}
	if liveCount(d2.Identity) != 1 {
		t.Fatalf("decoy contacts after the decoy's own save %d, want 1", liveCount(d2.Identity))
	}
}
