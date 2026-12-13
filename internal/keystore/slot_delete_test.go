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
	"path/filepath"
	"testing"
)

func TestDeleteOwnSlot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keystore.json")
	alice := &Keystore{Version: version, Username: "alice", Contacts: []Contact{}}
	duress := &Keystore{Version: version, Username: "alice-decoy", Contacts: []Contact{}}
	u, err := CreateFile(path, "pf", "alice-secret", "duress-secret", "net-secret", alice, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if st := u.LocalIdentityStatus(); !st.Last || !st.OnlyDevice {
		t.Fatalf("alice alone: %+v, want last and only device", st)
	}
	bobIdx, _, err := u.AddRealIdentity("bob-secret", "net-secret", &Keystore{Version: version, Username: "bob", Contacts: []Contact{}})
	if err != nil {
		t.Fatalf("AddRealIdentity: %v", err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	if st := u.LocalIdentityStatus(); st.Last {
		t.Fatalf("alice with bob: %+v, want not last", st)
	}
	bob, ok, err := LoadAndUnlock(path, "pf", "bob-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (bob): ok=%v err=%v", ok, err)
	}
	if st := bob.LocalIdentityStatus(); st.Last {
		t.Fatalf("bob with alice: %+v, want not last", st)
	}
	before := bob.Container.Slots[bobIdx]
	slots := len(bob.Container.Slots)

	if err := bob.DeleteOwnSlot(path); err != nil {
		t.Fatalf("DeleteOwnSlot: %v", err)
	}
	if err := bob.SaveSlot(path); err == nil {
		t.Fatal("a save after the deletion must be refused")
	}
	if err := bob.SaveSettings(path, []byte("{}")); err == nil {
		t.Fatal("a settings save after the deletion must be refused")
	}
	after := bob.Container.Slots[bobIdx]
	if len(after.Content) != len(before.Content) || len(after.Salt) != len(before.Salt) || len(after.WrappedKi) != len(before.WrappedKi) {
		t.Fatal("the deleted slot must keep its size")
	}
	if bytes.Equal(after.Content, before.Content) || bytes.Equal(after.WrappedKi, before.WrappedKi) {
		t.Fatal("the deleted slot must be overwritten")
	}
	if _, ok, _ := LoadAndUnlock(path, "pf", "bob-secret"); ok {
		t.Fatal("bob's password still opens a slot")
	}

	a, ok, err := LoadAndUnlock(path, "pf", "alice-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (alice): ok=%v err=%v", ok, err)
	}
	if st := a.LocalIdentityStatus(); !st.Last {
		t.Fatalf("alice after bob's deletion: %+v, want last", st)
	}
	d, _ := a.Devices()
	if p := d.SlotPool.Pending; len(p) == 0 || p[len(p)-1] != bobIdx {
		t.Fatalf("pool %v: the deleted slot's index must be back at its end", p)
	}

	// The pending slots are used up, the deleted one last, before the file
	// grows.
	var got []int
	for i, pw := range []string{"carol-secret", "dave-secret", "erin-secret"} {
		idx, _, err := a.AddRealIdentity(pw, "net-secret", &Keystore{Version: version, Username: pw, Contacts: []Contact{}})
		if err != nil {
			t.Fatalf("AddRealIdentity %d: %v", i, err)
		}
		got = append(got, idx)
	}
	if got[len(got)-1] != bobIdx {
		t.Fatalf("indices %v: the deleted slot is not reused", got)
	}
	if len(a.Container.Slots) != slots+4 {
		t.Fatalf("%d slots, want %d: the file grows only once the pool is used up", len(a.Container.Slots), slots+4)
	}

	dz, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (duress): ok=%v err=%v", ok, err)
	}
	if st := dz.LocalIdentityStatus(); !st.Last {
		t.Fatalf("decoy: %+v, want last", st)
	}
}
