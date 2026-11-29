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
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// contactNamed returns the only contact named username, test-only
// helper: production code identifies contacts by identity key.
func contactNamed(ks *keystore.Keystore, username string) (keystore.Contact, bool) {
	for _, c := range ks.ContactsSnapshot() {
		if c.Username == username {
			return c, true
		}
	}
	return keystore.Contact{}, false
}

// TestAddContactUpdate verifies that AddContact deduplicates by
// IdentityPub (the real unique identity), not by Username, same
// username, same IdentityPub is an update (e.g. LocalName changed);
// same IdentityPub with any other field different is still an update of
// the same contact.
func TestAddContactUpdate(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pub1 := bytes.Repeat([]byte{0x01}, 32)

	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: pub1})
	ks.AddContact(keystore.Contact{Username: "bob", LocalName: "Bobby", IdentityPub: pub1}) // update, same IdentityPub

	bob, ok := contactNamed(ks, "bob")
	if !ok {
		t.Fatal("contact bob not found")
	}
	if bob.LocalName != "Bobby" {
		t.Error("AddContact didn't update the existing contact (same IdentityPub)")
	}
	if len(ks.Contacts) != 1 {
		t.Errorf("want 1 contact, found %d", len(ks.Contacts))
	}
}

// TestAddContactSameUsernameDifferentPubCoexist verifies a real case: a
// contact does a nuke and reappears with a new identity under the SAME
// self-declared username, it must not be treated as an update of the
// old contact (it would lose its real identity), the two must coexist,
// distinguished by their real IdentityPub (the real unique identity,
// never the name, see AddContact).
func TestAddContactSameUsernameDifferentPubCoexist(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pubOld := bytes.Repeat([]byte{0x01}, 32)
	pubNew := bytes.Repeat([]byte{0x02}, 32)

	ks.AddContact(keystore.Contact{Username: "G1", IdentityPub: pubOld})
	ks.AddContact(keystore.Contact{Username: "G1", IdentityPub: pubNew})

	if len(ks.Contacts) != 2 {
		t.Fatalf("want 2 distinct homonymous contacts, found %d", len(ks.Contacts))
	}
	oldC, ok := ks.GetContactByPub(pubOld)
	if !ok || !bytes.Equal(oldC.IdentityPub, pubOld) {
		t.Error("the old G1 (pubOld) disappeared or was corrupted")
	}
	newC, ok := ks.GetContactByPub(pubNew)
	if !ok || !bytes.Equal(newC.IdentityPub, pubNew) {
		t.Error("the new G1 (pubNew) was not added correctly")
	}
}

// ── DeviceID / device key ───────────────────────────────────────────────────────

func TestNewGeneratesDeviceIdentity(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(ks.DeviceID) != 16 {
		t.Fatalf("DeviceID len = %d, want 16", len(ks.DeviceID))
	}
	if len(ks.DeviceIDHex()) != 32 {
		t.Fatalf("DeviceIDHex len = %d, want 32", len(ks.DeviceIDHex()))
	}
	priv := ks.DevicePrivKey()
	pub := ks.DevicePubKey()
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("DevicePrivKey len = %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("DevicePubKey len = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatal("DevicePubKey doesn't match the pubkey derived from DevicePrivKey")
	}
}

// ── KnownDevices / AllAuthorityPubKeys ───────────────────────────────────────────

func TestAppendKnownDeviceUpsert(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	devID := make([]byte, 16)
	rand.Read(devID)
	pub1 := make([]byte, 32)
	rand.Read(pub1)

	ks.AppendKnownDevice(keystore.DeviceRecord{DeviceID: devID, DevicePub: pub1, Label: "first"})
	if len(ks.KnownDevices) != 1 {
		t.Fatalf("want 1 known device, found %d", len(ks.KnownDevices))
	}

	// Same DeviceID, updated data (e.g. after a new indoor sync): must
	// overwrite, not accumulate a second record.
	pub2 := make([]byte, 32)
	rand.Read(pub2)
	ks.AppendKnownDevice(keystore.DeviceRecord{DeviceID: devID, DevicePub: pub2, Label: "updated"})
	if len(ks.KnownDevices) != 1 {
		t.Fatalf("want still 1 known device after the update, found %d", len(ks.KnownDevices))
	}
	if ks.KnownDevices[0].Label != "updated" || !bytes.Equal(ks.KnownDevices[0].DevicePub, pub2) {
		t.Error("AppendKnownDevice didn't overwrite the existing record for the same DeviceID")
	}
}

// TestNewGeneratesMLDSAIdentity verifies that New() always generates a
// durable ML-DSA-65 key for the network identity, reconstructible from
// the seed via the exposed accessors.
func TestNewGeneratesMLDSAIdentity(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(ks.MLDSAKey) != mldsa65.SeedSize {
		t.Fatalf("MLDSAKey len = %d, want %d", len(ks.MLDSAKey), mldsa65.SeedSize)
	}
	priv := ks.MLDSAPrivKey()
	pub := ks.MLDSAPubKey()
	if priv == nil || pub == nil {
		t.Fatal("MLDSAPrivKey()/MLDSAPubKey() = nil on a freshly created keystore")
	}
	if !pub.Equal(priv.Public()) {
		t.Fatal("MLDSAPubKey() doesn't match the pubkey derived from MLDSAPrivKey()")
	}
}

// TestConcurrentContactAccessNoRace verifies that the knock opener
// (invoked by an HTTP goroutine for every knock), reading through
// OpenKnock()/ContactsSnapshot() rather than iterating
// ks.Contacts directly, stays safe against concurrent AddContact/
// DeleteContact on the TUI/UI goroutine, both accessors are mutex
// protected. Under -race, this test fails on a data race even if no
// panic manifests.
func TestConcurrentContactAccessNoRace(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writers: continuously add/remove contacts.
	for i := range 4 {
		wg.Go(func() {
			username := fmt.Sprintf("contact-%d", i)
			pub := make([]byte, 32)
			for {
				select {
				case <-stop:
					return
				default:
				}
				rand.Read(pub)
				ks.AddContact(keystore.Contact{Username: username, IdentityPub: append([]byte(nil), pub...)})
				ks.DeleteContactByPub(pub)
			}
		})
	}

	// Readers: the same pattern as the knock opener and ContactsSnapshot
	// in production (cmd/main.go).
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _, _ = ks.OpenKnock([]byte("{}"))
				_ = ks.ContactsSnapshot()
				_, _ = contactNamed(ks, "contact-0")
			}
		})
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestTrustLevelDangerPrevailsOverAnything verifies that a danger in the
// contact's graph (here a substitution of its root waiting for the
// out-of-band choice) always makes TrustDanger win, even over the
// highest possible trust level (TrustVerifiedIntroduced).
func TestTrustLevelDangerPrevailsOverAnything(t *testing.T) {
	c := keystore.Contact{
		Verified:           true,
		IntroducedBy:       "carol",
		ModelSubstitutions: []keymodel.RootSubstitution{{}},
	}
	if lvl := c.TrustLevel(); lvl != keystore.TrustDanger {
		t.Errorf("TrustLevel = %v, want TrustDanger even with Verified+IntroducedBy", lvl)
	}
	if keystore.TrustDanger >= keystore.TrustUnknown {
		t.Errorf("TrustDanger (%d) must stay below TrustUnknown (%d)", keystore.TrustDanger, keystore.TrustUnknown)
	}

	// No conflict: the computation goes back to normal.
	c2 := keystore.Contact{Verified: true, IntroducedBy: "carol"}
	if lvl := c2.TrustLevel(); lvl != keystore.TrustVerifiedIntroduced {
		t.Errorf("TrustLevel without conflict = %v, want TrustVerifiedIntroduced", lvl)
	}
}

// TestStartRootRotationStashesOldKeysAndPopulatesPending verifies that
// StartRootSubstitution generates a new root, retains the previous one
// in the Old* vaults, applies the new one as current immediately, lists
// every contact as pending and, among the known devices, only those the
// new root certifies (here none).
func TestStartRootRotationStashesOldKeysAndPopulatesPending(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	oldIdentity := append([]byte(nil), ks.IdentityKey...)
	oldMLKEM := append([]byte(nil), ks.MLKEMKey...)
	oldMLDSA := append([]byte(nil), ks.MLDSAKey...)

	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: bytes.Repeat([]byte{0x01}, 32)})
	ks.AddContact(keystore.Contact{Username: "carol", IdentityPub: bytes.Repeat([]byte{0x02}, 32)})
	ks.AppendKnownDevice(keystore.DeviceRecord{DeviceID: bytes.Repeat([]byte{0xaa}, 16)})
	ks.AppendKnownDevice(keystore.DeviceRecord{DeviceID: bytes.Repeat([]byte{0xbb}, 16)})

	startSubstitution(t, ks)

	if bytes.Equal(ks.IdentityKey, oldIdentity) {
		t.Error("IdentityKey must change right after StartRootRotation")
	}
	if bytes.Equal(ks.MLKEMKey, oldMLKEM) {
		t.Error("MLKEMKey must change right after StartRootRotation")
	}
	if bytes.Equal(ks.MLDSAKey, oldMLDSA) {
		t.Error("MLDSAKey must change right after StartRootRotation")
	}
	if !ks.RootRotationInProgress() {
		t.Error("OldIdentityKey must stay populated during propagation")
	}

	if len(ks.RootRotationPendingContacts) != 2 {
		t.Fatalf("RootRotationPendingContacts = %v, want 2 contacts", ks.RootRotationPendingContacts)
	}
	if len(ks.RootRotationPendingDevices) != 0 {
		t.Fatalf("RootRotationPendingDevices = %d, want none outside the new root's list", len(ks.RootRotationPendingDevices))
	}

	seed, _, _ := keystore.NewRootWords()
	if err := ks.StartRootSubstitution(seed, nil); err == nil {
		t.Error("a second substitution while one is already in progress must fail")
	}
}

// TestRootRotationPendingSnapshotIsACopy verifies that the snapshot
// lists what is still pending, follows acks, and can't alter the
// keystore through the returned slices.
func TestRootRotationPendingSnapshotIsACopy(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	if c, d := ks.RootRotationPendingSnapshot(); len(c) != 0 || len(d) != 0 {
		t.Fatalf("snapshot before any rotation = %v, %v", c, d)
	}
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: bytes.Repeat([]byte{0x01}, 32)})
	ks.AddContact(keystore.Contact{Username: "carol", IdentityPub: bytes.Repeat([]byte{0x02}, 32)})
	startSubstitution(t, ks)

	contacts, devices := ks.RootRotationPendingSnapshot()
	if len(contacts) != 2 || len(devices) != 0 {
		t.Fatalf("snapshot = %v, %d devices; want 2 contacts, no device", contacts, len(devices))
	}
	contacts[0][0] = 0xff
	if again, _ := ks.RootRotationPendingSnapshot(); again[0][0] == 0xff {
		t.Error("changing the snapshot changed the keystore")
	}

	ks.AckRootRotationContact(bytes.Repeat([]byte{0x01}, 32))
	if contacts, _ := ks.RootRotationPendingSnapshot(); len(contacts) != 1 || !bytes.Equal(contacts[0], bytes.Repeat([]byte{0x02}, 32)) {
		t.Errorf("snapshot after bob's ack = %v, want [carol]", contacts)
	}
}

// TestAckRootRotationContactAndDeviceFinalizes verifies that each
// contact ack removes its pending entry, is idempotent (a duplicate ack
// → false), and that the Old* vaults are cleared once no contact is
// pending.
func TestAckRootRotationContactAndDeviceFinalizes(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: bytes.Repeat([]byte{0x01}, 32)})
	ks.AddContact(keystore.Contact{Username: "carol", IdentityPub: bytes.Repeat([]byte{0x02}, 32)})
	startSubstitution(t, ks)

	if ks.AckRootRotationContact(bytes.Repeat([]byte{0x03}, 32)) {
		t.Error("the ack of a contact never pending must return false")
	}
	if !ks.AckRootRotationContact(bytes.Repeat([]byte{0x01}, 32)) {
		t.Error("bob's ack must return true")
	}
	if ks.AckRootRotationContact(bytes.Repeat([]byte{0x01}, 32)) {
		t.Error("a second ack from the same contact (duplicate) must return false")
	}
	ks.MaybeFinalizeRootRotation()
	if !ks.RootRotationInProgress() {
		t.Error("the Old* vaults must not be zeroed while a contact is still pending")
	}
	ks.AckRootRotationContact(bytes.Repeat([]byte{0x02}, 32))
	ks.MaybeFinalizeRootRotation()
	if ks.RootRotationInProgress() {
		t.Error("the Old* vaults must be zeroed as soon as no contact is pending")
	}
}

// startSubstitution starts a substitution of ks's root certifying only
// this device.
func startSubstitution(t *testing.T, ks *keystore.Keystore) {
	t.Helper()
	seed, _, err := keystore.NewRootWords()
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.StartRootSubstitution(seed, nil); err != nil {
		t.Fatalf("StartRootSubstitution: %v", err)
	}
}

// TestMaybeFinalizeRootRotationNoopWithoutRotation verifies that
// MaybeFinalizeRootRotation is a safe no-op when no root rotation was
// ever started.
func TestMaybeFinalizeRootRotationNoopWithoutRotation(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	ks.MaybeFinalizeRootRotation() // must not panic nor change anything
	if ks.RootRotationInProgress() {
		t.Error("OldIdentityKey must never be populated without a started rotation")
	}
}

// TestGetContactByPubReturnsCopy covers the copy semantics: changing the
// returned contact or its devices leaves the keystore untouched; only
// UpdateContactByPub changes it.
func TestGetContactByPubReturnsCopy(t *testing.T) {
	ks, err := keystore.New("me")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: pub})

	c, _ := ks.GetContactByPub(pub)
	c.LocalName = "changed"
	if got, _ := ks.GetContactByPub(pub); got.LocalName != "" {
		t.Fatalf("a change to the returned copy reached the keystore: %+v", got)
	}

	if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
		c.LocalName = "bobby"
	}) {
		t.Fatal("UpdateContactByPub: contact not found")
	}
	if got, _ := ks.GetContactByPub(pub); got.LocalName != "bobby" {
		t.Errorf("UpdateContactByPub not applied: %+v", got)
	}
}

// TestUpdateContactByPubConcurrentWithSave runs updates of the same
// contact concurrently with saves: run with -race, no access may be
// unsynchronized and no update may be lost.
func TestUpdateContactByPubConcurrentWithSave(t *testing.T) {
	ks, err := keystore.New("me")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: pub})
	path := filepath.Join(t.TempDir(), "ks")
	u := openSlotFile(t, path, ks)

	const n = 50
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
				c.LastAckAt = c.LastAckAt.Add(time.Second)
				c.LocalName = fmt.Sprint(i)
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			if err := u.SaveSlot(path); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
	if got, _ := ks.GetContactByPub(pub); got.LastAckAt.Sub(time.Time{}) != n*time.Second {
		t.Errorf("LastAckAt advanced by %v, want %v", got.LastAckAt.Sub(time.Time{}), n*time.Second)
	}
}

// TestGetSavedGroupReturnsCopy covers the saved groups' copy semantics:
// changing the returned group's members leaves the keystore untouched.
func TestGetSavedGroupReturnsCopy(t *testing.T) {
	ks, err := keystore.New("me")
	if err != nil {
		t.Fatal(err)
	}
	ks.AddSavedGroup(keystore.SavedGroup{LocalName: "g", GroupID: "id", Members: []keystore.SavedGroupMember{{Username: "bob"}}})

	g, ok := ks.GetSavedGroup("g")
	if !ok {
		t.Fatal("GetSavedGroup: not found")
	}
	g.Members[0].Username = "changed"
	snap := ks.SavedGroupsSnapshot()
	snap[0].Members[0].Username = "changed too"
	if got, _ := ks.GetSavedGroup("id"); got.Members[0].Username != "bob" {
		t.Errorf("a change to a returned copy reached the keystore: %+v", got)
	}
}

// TestKnownDevicesSnapshotIsACopy verifies that the snapshot follows the
// devices learned by a sync and that changing it leaves the keystore
// untouched.
func TestKnownDevicesSnapshotIsACopy(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := ks.KnownDevicesSnapshot(); len(got) != 0 {
		t.Fatalf("snapshot of a fresh keystore = %v", got)
	}
	ks.AppendKnownDevice(keystore.DeviceRecord{DeviceID: bytes.Repeat([]byte{0xaa}, 16), Label: "phone"})
	ks.MergeKnownDevices([]keystore.DeviceRecord{{DeviceID: bytes.Repeat([]byte{0xbb}, 16), Label: "laptop"}})

	snap := ks.KnownDevicesSnapshot()
	if len(snap) != 2 || snap[0].Label != "phone" || snap[1].Label != "laptop" {
		t.Fatalf("snapshot = %+v, want phone and laptop", snap)
	}
	snap[0].Label = "changed"
	snap[0].DeviceID[0] = 0
	if again := ks.KnownDevicesSnapshot(); again[0].Label != "phone" || again[0].DeviceID[0] != 0xaa {
		t.Error("changing the snapshot changed the keystore")
	}
}

// namePub is a deterministic 32-byte identity key per name, test-only.
func namePub(name string) []byte {
	h := sha256.Sum256([]byte("test-identity:" + name))
	return h[:]
}

// openSlotFile creates a slot file at path holding ks, its session
// unlocked.
func openSlotFile(t *testing.T, path string, ks *keystore.Keystore) *keystore.UnlockedSlot {
	t.Helper()
	duress, err := keystore.New("decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := keystore.CreateFile(path, "file-pw", "identity-pw", "decoy-pw", "net-pw", ks, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	return u
}
