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
	"os"
	"path/filepath"
	"testing"
)

// TestDuressLoginObliteratesRealIdentityOnDisk reproduces the exact
// sequence a real login does: create a file with a real identity (one
// saved contact) and the shared duress one, log in once with the
// duress combination (same branch unlockKeystoreSession takes), then
// confirm a second, independent load with the real combination no
// longer opens anything, on disk, not just in memory.
func TestDuressLoginObliteratesRealIdentityOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keystore.json")

	real, err := New("alice")
	if err != nil {
		t.Fatalf("New(real): %v", err)
	}
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New(duress): %v", err)
	}

	session, err := CreateFile(path, "file-pw", "real-pw", "duress-pw", "net-pw", real, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	session.Identity.Contacts[0] = Contact{IdentityPub: []byte("a real contact's pubkey")}
	if err := session.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}

	// Sanity check: the real combination opens and sees the contact just
	// saved, BEFORE any duress login happens.
	preSession, ok, err := LoadAndUnlock(path, "file-pw", "real-pw")
	if err != nil || !ok {
		t.Fatalf("real login before duress: ok=%v err=%v", ok, err)
	}
	if len(preSession.Identity.Contacts[0].IdentityPub) == 0 {
		t.Fatal("real contact missing before the duress login even happened")
	}

	// Same branch as unlockKeystoreSession: log in with the duress
	// combination, then obliterate every other slot immediately.
	duressSession, ok, err := LoadAndUnlock(path, "file-pw", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("duress login: ok=%v err=%v", ok, err)
	}
	if !duressSession.Identity.IsDuress {
		t.Fatal("expected the duress combination to resolve to the duress identity")
	}
	if err := ObliterateOtherSlots(duressSession.Container, duressSession.Idx); err != nil {
		t.Fatalf("ObliterateOtherSlots: %v", err)
	}
	if err := WriteSlotContainer(path, duressSession.Container); err != nil {
		t.Fatalf("WriteSlotContainer: %v", err)
	}

	// The real combination must now fail completely.
	if _, ok, err := LoadAndUnlock(path, "file-pw", "real-pw"); ok || err != nil {
		t.Fatalf("real login still works after duress obliteration: ok=%v err=%v", ok, err)
	}

	// Duress itself must still log in normally afterward.
	postSession, ok, err := LoadAndUnlock(path, "file-pw", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("duress login after obliteration: ok=%v err=%v", ok, err)
	}
	if !postSession.Identity.IsDuress {
		t.Fatal("duress identity lost its own IsDuress flag")
	}
}

func TestObliterateOtherSlotsDestroysEveryOtherSlot(t *testing.T) {
	c, realIdx, duressIdx, _, duressKi, _, err := newSlotContainer("pf", "real-secret", "duress-secret")
	if err != nil {
		t.Fatalf("newSlotContainer: %v", err)
	}
	if len(c.Slots) != 3 {
		t.Fatalf("expected 3 slots at birth, got %d", len(c.Slots))
	}

	origLens := make([]int, len(c.Slots))
	for i, s := range c.Slots {
		origLens[i] = len(s.Salt) + len(s.WrapNonce) + len(s.WrappedKi) + len(s.ContentNonce) + len(s.Content)
	}

	if err := ObliterateOtherSlots(c, duressIdx); err != nil {
		t.Fatalf("ObliterateOtherSlots: %v", err)
	}

	// The real identity's password combination must no longer open
	// anything.
	if _, ok := unwrapKi(c.Slots[realIdx], "pf", "real-secret"); ok {
		t.Fatal("real slot still opens after obliteration")
	}
	// Nothing in the file should open under the real combination at
	// all, not just the index it used to live at.
	for i, s := range c.Slots {
		if i == duressIdx {
			continue
		}
		if _, ok := unwrapKi(s, "pf", "real-secret"); ok {
			t.Fatalf("slot %d unexpectedly opens under the real password after obliteration", i)
		}
	}
	// The kept (duress) slot must be completely untouched.
	gotKi, ok := unwrapKi(c.Slots[duressIdx], "pf", "duress-secret")
	if !ok || string(gotKi) != string(duressKi) {
		t.Fatal("duress slot was altered by ObliterateOtherSlots")
	}

	// Every slot's total byte size must be unchanged, no size tell.
	for i, s := range c.Slots {
		gotLen := len(s.Salt) + len(s.WrapNonce) + len(s.WrappedKi) + len(s.ContentNonce) + len(s.Content)
		if gotLen != origLens[i] {
			t.Fatalf("slot %d size changed: before=%d after=%d", i, origLens[i], gotLen)
		}
	}
}

// TestNukexObliteratesEveryRealIdentity reproduces the obliteration
// runNukeOverwriteInPlace (cmd/main.go) performs after a nuke trigger:
// the triggering real identity ("alice") shares the file with another
// real identity ("bob") and the decoy. Afterward neither real
// password opens anything, the decoy still opens, and every slot
// keeps its size.
func TestNukexObliteratesEveryRealIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keystore.json")

	alice, err := New("alice")
	if err != nil {
		t.Fatalf("New(alice): %v", err)
	}
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New(duress): %v", err)
	}

	session, err := CreateFile(path, "file-pw", "alice-pw", "duress-pw", "net-pw", alice, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}

	bob, err := New("bob")
	if err != nil {
		t.Fatalf("New(bob): %v", err)
	}
	if _, _, err := session.AddRealIdentity("bob-pw", "net-pw", bob); err != nil {
		t.Fatalf("AddRealIdentity(bob): %v", err)
	}
	if err := session.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot after AddRealIdentity: %v", err)
	}
	if _, ok, err := LoadAndUnlock(path, "file-pw", "bob-pw"); err != nil || !ok {
		t.Fatalf("bob login before trigger: ok=%v err=%v", ok, err)
	}

	sizes := make([]int, len(session.Container.Slots))
	for i, s := range session.Container.Slots {
		sizes[i] = len(s.Salt) + len(s.WrapNonce) + len(s.WrappedKi) + len(s.ContentNonce) + len(s.Content)
	}

	if err := session.ObliterateAllButDuressAndWrite(path); err != nil {
		t.Fatalf("ObliterateAllButDuressAndWrite: %v", err)
	}

	for _, pw := range []string{"alice-pw", "bob-pw"} {
		if _, ok, err := LoadAndUnlock(path, "file-pw", pw); ok || err != nil {
			t.Fatalf("%s still opens after the trigger: ok=%v err=%v", pw, ok, err)
		}
	}
	decoy, ok, err := LoadAndUnlock(path, "file-pw", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("decoy login after the trigger: ok=%v err=%v", ok, err)
	}
	if decoy.Identity.Username != "alice-decoy" {
		t.Fatalf("decoy corrupted: got username %q", decoy.Identity.Username)
	}
	if len(decoy.Container.Slots) != len(sizes) {
		t.Fatalf("slot count changed: before=%d after=%d", len(sizes), len(decoy.Container.Slots))
	}
	for i, s := range decoy.Container.Slots {
		if got := len(s.Salt) + len(s.WrapNonce) + len(s.WrappedKi) + len(s.ContentNonce) + len(s.Content); got != sizes[i] {
			t.Fatalf("slot %d size changed: before=%d after=%d", i, sizes[i], got)
		}
	}

	// The decoy, promoted from the obliterated session, still works.
	if _, err := session.PromoteDuress(); err != nil {
		t.Fatalf("PromoteDuress after obliteration: %v", err)
	}
}

func TestObliterateOtherSlotsKeepsRequestedIndexByteForByte(t *testing.T) {
	c, realIdx, _, realKi, _, _, err := newSlotContainer("pf", "real-secret", "duress-secret")
	if err != nil {
		t.Fatalf("newSlotContainer: %v", err)
	}
	before := c.Slots[realIdx]

	if err := ObliterateOtherSlots(c, realIdx); err != nil {
		t.Fatalf("ObliterateOtherSlots: %v", err)
	}

	after := c.Slots[realIdx]
	if string(before.Salt) != string(after.Salt) ||
		string(before.WrapNonce) != string(after.WrapNonce) ||
		string(before.WrappedKi) != string(after.WrappedKi) ||
		string(before.ContentNonce) != string(after.ContentNonce) ||
		string(before.Content) != string(after.Content) {
		t.Fatal("the kept slot was mutated")
	}
	gotKi, ok := unwrapKi(c.Slots[realIdx], "pf", "real-secret")
	if !ok || string(gotKi) != string(realKi) {
		t.Fatal("kept slot no longer opens with its own password after ObliterateOtherSlots")
	}
}

// TestObliterateAllAndWrite: every slot of the file is overwritten, the
// decoy's included, and no save of the session writes the file again
// once it is deleted.
func TestObliterateAllAndWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keystore.json")
	alice := &Keystore{Version: version, Username: "alice", Contacts: []Contact{}}
	duress := &Keystore{Version: version, Username: "alice-decoy", Contacts: []Contact{}}
	u, err := CreateFile(path, "pf", "alice-pw", "duress-pw", "net-pw", alice, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if _, _, err := u.AddRealIdentity("bob-pw", "net-pw", &Keystore{Version: version, Username: "bob", Contacts: []Contact{}}); err != nil {
		t.Fatalf("AddRealIdentity: %v", err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	if err := u.ObliterateAllAndWrite(path); err != nil {
		t.Fatalf("ObliterateAllAndWrite: %v", err)
	}
	for _, pw := range []string{"alice-pw", "bob-pw", "duress-pw"} {
		if _, ok, err := LoadAndUnlock(path, "pf", pw); ok || err != nil {
			t.Fatalf("%s still opens: ok=%v err=%v", pw, ok, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := u.SaveSlot(path); err == nil {
		t.Fatal("a save after the overwrite must be refused")
	}
	if err := u.SaveSettings(path, []byte("{}")); err == nil {
		t.Fatal("a settings save after the overwrite must be refused")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the deleted file was written again: %v", err)
	}
}
