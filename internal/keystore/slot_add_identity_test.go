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
	"errors"
	"path/filepath"
	"testing"
)

// newAddIdentityFile creates a file with alice, her decoy and bob, and
// returns its path and alice's session.
func newAddIdentityFile(t *testing.T) (string, *UnlockedSlot) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keystore")
	alice, err := New("alice")
	if err != nil {
		t.Fatalf("New(alice): %v", err)
	}
	decoy, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New(decoy): %v", err)
	}
	u, err := CreateFile(path, "file-pw", "alice-pw", "duress-pw", "net-pw", alice, decoy, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	bob, err := New("bob")
	if err != nil {
		t.Fatalf("New(bob): %v", err)
	}
	if _, _, err := u.AddRealIdentity("bob-pw", "net-pw", bob); err != nil {
		t.Fatalf("AddRealIdentity(bob): %v", err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	return path, u
}

// checkAddedFromDecoy checks a file where the decoy added carol under
// "carol-pw" and network password "carol-net": carol opens with her
// devices section and network key, reaches the decoy, and adds a further
// identity through the new pool.
func checkAddedFromDecoy(t *testing.T, path string, carol *Keystore) {
	t.Helper()
	c, ok, err := LoadAndUnlock(path, "file-pw", "carol-pw")
	if err != nil || !ok {
		t.Fatalf("carol login: ok=%v err=%v", ok, err)
	}
	if err := c.CheckNetPassword("carol-net"); err != nil {
		t.Fatalf("carol network key: %v", err)
	}
	d, ok := c.Devices()
	if !ok {
		t.Fatal("carol cannot open the devices section")
	}
	if !bytes.Equal(d.DeviceID, carol.DeviceID) || len(d.Siblings) != 0 {
		t.Fatalf("devices section: DeviceID %x (want %x), %d siblings", d.DeviceID, carol.DeviceID, len(d.Siblings))
	}
	p, err := c.PromoteDuress()
	if err != nil || p.Identity.Username != "alice-decoy" {
		t.Fatalf("carol's decoy: %v", err)
	}
	dec, ok, err := LoadAndUnlock(path, "file-pw", "duress-pw")
	if err != nil || !ok || !bytes.Equal(dec.Identity.DeviceID, carol.DeviceID) {
		t.Fatalf("decoy after the add: ok=%v err=%v", ok, err)
	}
	dave, err := New("dave")
	if err != nil {
		t.Fatalf("New(dave): %v", err)
	}
	if _, _, err := c.AddRealIdentity("dave-pw", "carol-net", dave); err != nil {
		t.Fatalf("AddRealIdentity(dave) from carol: %v", err)
	}
	if err := c.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot(carol): %v", err)
	}
	for _, pw := range []string{"carol-pw", "dave-pw"} {
		if _, ok, err := LoadAndUnlock(path, "file-pw", pw); err != nil || !ok {
			t.Fatalf("%s after dave's add: ok=%v err=%v", pw, ok, err)
		}
	}
}

func TestAddRealIdentityWrongNetPassword(t *testing.T) {
	_, u := newAddIdentityFile(t)
	n := len(u.Container.Slots)
	carol, err := New("carol")
	if err != nil {
		t.Fatalf("New(carol): %v", err)
	}
	if _, _, err := u.AddRealIdentity("carol-pw", "wrong", carol); !errors.Is(err, ErrNetPassword) {
		t.Fatalf("wrong network password: err=%v, want ErrNetPassword", err)
	}
	if len(u.Container.Slots) != n {
		t.Fatalf("slots changed on a refused add: %d, was %d", len(u.Container.Slots), n)
	}
}

func TestAddRealIdentityFromDecoyAfterNukex(t *testing.T) {
	path, u := newAddIdentityFile(t)
	if err := u.ObliterateAllButDuressAndWrite(path); err != nil {
		t.Fatalf("ObliterateAllButDuressAndWrite: %v", err)
	}
	decoy, err := u.PromoteDuress()
	if err != nil {
		t.Fatalf("PromoteDuress: %v", err)
	}
	carol, err := New("carol")
	if err != nil {
		t.Fatalf("New(carol): %v", err)
	}
	slots, section := len(decoy.Container.Slots), len(decoy.Container.Devices.Content)
	if _, _, err := decoy.AddRealIdentity("carol-pw", "carol-net", carol); err != nil {
		t.Fatalf("AddRealIdentity from the decoy: %v", err)
	}
	if len(decoy.Container.Slots) != slots || len(decoy.Container.Devices.Content) != section {
		t.Fatalf("file shape changed: %d slots (was %d), devices section %d bytes (was %d)",
			len(decoy.Container.Slots), slots, len(decoy.Container.Devices.Content), section)
	}
	if err := decoy.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot(decoy): %v", err)
	}
	checkAddedFromDecoy(t, path, carol)
}

func TestAddRealIdentityFromDecoyLogin(t *testing.T) {
	path, _ := newAddIdentityFile(t)
	decoy, ok, err := LoadAndUnlock(path, "file-pw", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("decoy login: ok=%v err=%v", ok, err)
	}
	carol, err := New("carol")
	if err != nil {
		t.Fatalf("New(carol): %v", err)
	}
	// Before the other slots are obliterated the decoy cannot tell them
	// from noise: the add is refused and nothing changes.
	n := len(decoy.Container.Slots)
	if _, _, err := decoy.AddRealIdentity("carol-pw", "carol-net", carol); err == nil {
		t.Fatal("decoy added an identity before obliterating the other slots")
	}
	if len(decoy.Container.Slots) != n {
		t.Fatal("slots changed on a refused add")
	}
	if err := decoy.ObliterateOtherSlotsAndWrite(path); err != nil {
		t.Fatalf("ObliterateOtherSlotsAndWrite: %v", err)
	}
	if _, _, err := decoy.AddRealIdentity("carol-pw", "file-pw", carol); err == nil {
		t.Fatal("network password equal to the file password accepted")
	}
	if _, _, err := decoy.AddRealIdentity("carol-pw", "carol-net", carol); err != nil {
		t.Fatalf("AddRealIdentity from the decoy: %v", err)
	}
	if err := decoy.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot(decoy): %v", err)
	}
	for _, pw := range []string{"alice-pw", "bob-pw"} {
		if _, ok, _ := LoadAndUnlock(path, "file-pw", pw); ok {
			t.Fatalf("%s opens again after the decoy's add", pw)
		}
	}
	checkAddedFromDecoy(t, path, carol)
}
