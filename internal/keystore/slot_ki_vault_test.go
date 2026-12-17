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
	"reflect"
	"testing"
)

// TestSlotKiInVault: an open session keeps K_i only in the RAM vault,
// never as plaintext in a field of UnlockedSlot, and still saves and
// reopens its slot with it.
func TestSlotKiInVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ks.bin")
	real, err := New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, err := CreateFile(path, "file-pw", "real-pw", "duress-pw", "net-pw", real, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	check := func(u *UnlockedSlot) {
		t.Helper()
		if !u.ki.isSet() {
			t.Fatal("K_i not in the vault")
		}
		ki := u.ki.bytes()
		v := reflect.ValueOf(u).Elem()
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Uint8 && bytes.Equal(f.Bytes(), ki) {
				t.Fatalf("K_i in clear in field %s", v.Type().Field(i).Name)
			}
		}
	}
	check(u)
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	r, ok, err := LoadAndUnlock(path, "file-pw", "real-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	check(r)
	if r.Identity.Username != "alice" {
		t.Fatalf("reopened %q, want alice", r.Identity.Username)
	}
	p, err := r.PromoteDuress()
	if err != nil {
		t.Fatalf("PromoteDuress: %v", err)
	}
	check(p)
}

// TestDuressKiStaysInKeystore: K_i_duress never reaches the caller.
// AddMirroredContacts, EmptyMirroredContact and OverwriteAllContacts
// return no slice equal to it, SaveWithDuress reseals the decoy slot
// without being given it, and the decoy opens with its own password.
func TestDuressKiStaysInKeystore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ks.bin")
	real := &Keystore{Version: version, Username: "alice", Contacts: []Contact{}}
	duress := &Keystore{Version: version, Username: "alice-decoy", Contacts: []Contact{}}
	u, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	duressKi, err := u.openDuressAccess()
	if err != nil {
		t.Fatalf("openDuressAccess: %v", err)
	}
	notKey := func(op string, bs ...[]byte) {
		t.Helper()
		for _, b := range bs {
			if len(b) > 0 && bytes.Equal(b, duressKi) {
				t.Fatalf("%s returned K_i_duress", op)
			}
		}
	}
	fake := func(map[string]bool) Contact { return Contact{Username: "fake-carol"} }
	_, _, _, idx, plain, err := u.AddMirroredContacts([]Contact{{Username: "carol", IdentityPub: bytes.Repeat([]byte{7}, 32)}}, fake)
	if err != nil {
		t.Fatalf("AddMirroredContacts: %v", err)
	}
	notKey("AddMirroredContacts", plain)
	if err := u.SaveWithDuress(path, idx, plain); err != nil {
		t.Fatalf("SaveWithDuress: %v", err)
	}
	d, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok || d.Identity.Contacts[0].Username != "fake-carol" {
		t.Fatalf("decoy after SaveWithDuress: ok=%v err=%v", ok, err)
	}
	idx, plain, _, err = u.EmptyMirroredContact(0)
	if err != nil {
		t.Fatalf("EmptyMirroredContact: %v", err)
	}
	notKey("EmptyMirroredContact", plain)
	if err := u.SaveWithDuress(path, idx, plain); err != nil {
		t.Fatalf("SaveWithDuress (empty): %v", err)
	}
	if _, _, _, _, _, err := u.AddMirroredContacts([]Contact{{Username: "dave", IdentityPub: bytes.Repeat([]byte{8}, 32)}}, fake); err != nil {
		t.Fatalf("AddMirroredContacts: %v", err)
	}
	_, plain, _, err = u.OverwriteAllContacts()
	if err != nil {
		t.Fatalf("OverwriteAllContacts: %v", err)
	}
	notKey("OverwriteAllContacts", plain)
}

// TestOpenDuressAccessEmptyField: an empty or malformed DuressAccess
// field is an error, never a panic.
func TestOpenDuressAccessEmptyField(t *testing.T) {
	ki := bytes.Repeat([]byte{1}, keyLen)
	if _, err := OpenDuressAccess(ki, DuressAccessField{}); err == nil {
		t.Fatal("empty field opened")
	}
	if _, err := OpenDuressAccess(ki, DuressAccessField{Nonce: []byte{1, 2, 3}, Wrapped: make([]byte, keyLen+gcmTagLen)}); err == nil {
		t.Fatal("short nonce opened")
	}
}

// TestSectionKeysInVault: an open session keeps K_settings and
// K_devices only in the RAM vault, no []byte field of UnlockedSlot
// holds either, and both sections still open, save and reopen.
func TestSectionKeysInVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ks.bin")
	real, err := New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, err := CreateFile(path, "file-pw", "real-pw", "duress-pw", "net-pw", real, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	check := func(u *UnlockedSlot, wantDevices bool) {
		t.Helper()
		if !u.settingsKey.isSet() {
			t.Fatal("K_settings not in the vault")
		}
		if u.hasDevicesKey() != wantDevices {
			t.Fatalf("K_devices in the vault: %v, want %v", u.hasDevicesKey(), wantDevices)
		}
		keys := [][]byte{u.settingsKey.bytes(), u.devicesKey.bytes()}
		v := reflect.ValueOf(u).Elem()
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.Kind() != reflect.Slice || f.Type().Elem().Kind() != reflect.Uint8 {
				continue
			}
			for _, k := range keys {
				if len(k) > 0 && bytes.Equal(f.Bytes(), k) {
					t.Fatalf("section key in clear in field %s", v.Type().Field(i).Name)
				}
			}
		}
	}
	check(u, true)
	if err := u.SaveSettings(path, []byte(`{"x":1}`)); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if err := u.SaveDeviceLabel(path, "desk"); err != nil {
		t.Fatalf("SaveDeviceLabel: %v", err)
	}
	r, ok, err := LoadAndUnlock(path, "file-pw", "real-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	check(r, true)
	if got, err := r.Settings(); err != nil || string(got) != `{"x":1}` {
		t.Fatalf("Settings: %q, %v", got, err)
	}
	if d, ok := r.Devices(); !ok || d.DeviceLabel != "desk" {
		t.Fatalf("Devices: ok=%v label=%q", ok, d.DeviceLabel)
	}
	p, err := r.PromoteDuress()
	if err != nil {
		t.Fatalf("PromoteDuress: %v", err)
	}
	check(p, false)
	if got, err := p.Settings(); err != nil || string(got) != `{"x":1}` {
		t.Fatalf("Settings after PromoteDuress: %q, %v", got, err)
	}
}
