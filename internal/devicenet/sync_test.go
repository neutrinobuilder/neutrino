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

package devicenet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/keystore"
)

// addSyncTestContact adds the live contact name with IdentityPub pub to
// u; readdedAt, if not zero, is the contact's ReaddedAt.
func addSyncTestContact(t *testing.T, u *keystore.UnlockedSlot, path, name string, pub []byte, readdedAt time.Time) {
	t.Helper()
	added, _, _, idx, ki, plain, err := u.AddMirroredContacts([]keystore.Contact{{Username: name, IdentityPub: pub, ReaddedAt: readdedAt}}, func(map[string]bool) keystore.Contact {
		return keystore.Contact{Username: "decoy"}
	})
	if err != nil || added != 1 {
		t.Fatalf("AddMirroredContacts: added=%d err=%v", added, err)
	}
	if err := u.SaveWithDuress(path, idx, ki, plain); err != nil {
		t.Fatal(err)
	}
}

// deleteSyncTestContact deletes pub from u as the real deletion path
// does: tombstone row, then the emptied entry and its decoy mirror.
func deleteSyncTestContact(t *testing.T, u *keystore.UnlockedSlot, path string, pub []byte) {
	t.Helper()
	idx := -1
	for i, c := range u.Identity.ContactsSnapshot() {
		if bytes.Equal(c.IdentityPub, pub) {
			idx = i
		}
	}
	if idx == -1 {
		t.Fatal("contact to delete not found")
	}
	u.Identity.RecordContactDeletion(pub)
	duressIdx, ki, plain, hadMirror, err := u.EmptyMirroredContact(idx)
	if err != nil {
		t.Fatal(err)
	}
	if hadMirror {
		err = u.SaveWithDuress(path, duressIdx, ki, plain)
	} else {
		err = u.SaveSlot(path)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func hasLiveContact(u *keystore.UnlockedSlot, pub []byte) bool {
	for _, c := range u.Identity.ContactsSnapshot() {
		if bytes.Equal(c.IdentityPub, pub) {
			return true
		}
	}
	return false
}

func newContactPub(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// TestIdentityUpdateCarriesDeletion: a contact deleted on B, a valid
// sibling of A, disappears from A when A merges B's identity update, with
// no contact_tombstone round trip.
func TestIdentityUpdateCarriesDeletion(t *testing.T) {
	pathA, a := newDeviceTestFile(t, "A")
	pathB, b := newDeviceTestFile(t, "B")
	admit(t, a, pathA, ownEntry(t, b))
	pub := newContactPub(t)
	addSyncTestContact(t, a, pathA, "carol", pub, time.Time{})
	addSyncTestContact(t, b, pathB, "carol", pub, time.Time{})
	deleteSyncTestContact(t, b, pathB, pub)

	data, err := IdentityUpdateData(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MergeSyncData(a, pathA, config.Default(), data, nil, nil); err != nil {
		t.Fatal(err)
	}
	if hasLiveContact(a, pub) {
		t.Fatal("contact deleted on B still live on A")
	}
	if !a.Identity.HasDeletedContact(pub) {
		t.Fatal("A did not adopt B's tombstone")
	}
}

// TestIdentityUpdateKeepsLaterReadd: a contact A re-added by hand after
// B's deletion stays on A when B's update arrives.
func TestIdentityUpdateKeepsLaterReadd(t *testing.T) {
	pathA, a := newDeviceTestFile(t, "A")
	pathB, b := newDeviceTestFile(t, "B")
	pub := newContactPub(t)
	addSyncTestContact(t, b, pathB, "carol", pub, time.Time{})
	deleteSyncTestContact(t, b, pathB, pub)
	addSyncTestContact(t, a, pathA, "carol", pub, time.Now().Add(time.Minute))

	data, err := IdentityUpdateData(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MergeSyncData(a, pathA, config.Default(), data, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !hasLiveContact(a, pub) {
		t.Fatal("contact re-added on A after B's deletion was deleted")
	}
	if a.Identity.HasDeletedContact(pub) {
		t.Fatal("tombstone applies on A despite the later re-add")
	}
}

// TestIdentityUpdateFromStrangerIgnored: the identity data of a device
// that is not a sibling of A, here a device of another network, never
// reaches A's identity.
func TestIdentityUpdateFromStrangerIgnored(t *testing.T) {
	pathA, a := newDeviceTestFile(t, "A")
	pathB, b := newDeviceTestFile(t, "B")
	pub := newContactPub(t)
	addSyncTestContact(t, a, pathA, "carol", pub, time.Time{})
	addSyncTestContact(t, b, pathB, "carol", pub, time.Time{})
	deleteSyncTestContact(t, b, pathB, pub)
	data, err := IdentityUpdateData(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MergeSyncData(a, pathA, config.Default(), data, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !hasLiveContact(a, pub) {
		t.Fatal("A took a deletion from a device that is not its sibling")
	}
}
