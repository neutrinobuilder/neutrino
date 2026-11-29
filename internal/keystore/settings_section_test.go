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

func newSettingsTestFile(t *testing.T, payload []byte) (string, *UnlockedSlot) {
	t.Helper()
	real, err := New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	duress, err := New("decoy")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	path := filepath.Join(t.TempDir(), "keystore")
	u, err := CreateFile(path, "pf", "real-pw", "duress-pw", "net-pw", real, duress, payload)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	return path, u
}

func TestSettingsSectionReachableFromRealAndDuress(t *testing.T) {
	payload := []byte(`{"message_ttl":"5m"}`)
	path, _ := newSettingsTestFile(t, payload)

	for _, pw := range []string{"real-pw", "duress-pw"} {
		u, ok, err := LoadAndUnlock(path, "pf", pw)
		if err != nil || !ok {
			t.Fatalf("LoadAndUnlock(%s): ok=%v err=%v", pw, ok, err)
		}
		got, err := u.Settings()
		if err != nil {
			t.Fatalf("Settings(%s): %v", pw, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("Settings(%s) = %q, want %q", pw, got, payload)
		}
	}
}

func TestSettingsSectionSaveAndReopen(t *testing.T) {
	path, u := newSettingsTestFile(t, []byte(`{}`))
	updated := []byte(`{"time_nuke_timeout":"15m"}`)
	if err := u.SaveSettings(path, updated); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	reopened, ok, err := LoadAndUnlock(path, "pf", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	got, err := reopened.Settings()
	if err != nil || !bytes.Equal(got, updated) {
		t.Fatalf("Settings = %q (err %v), want %q", got, err, updated)
	}
}

func TestSettingsSectionSizeIsFixed(t *testing.T) {
	key, err := newSlotKi()
	if err != nil {
		t.Fatalf("newSlotKi: %v", err)
	}
	small, err := sealSettingsSection(key, []byte(`{}`))
	if err != nil {
		t.Fatalf("seal small: %v", err)
	}
	large, err := sealSettingsSection(key, bytes.Repeat([]byte("x"), 8000))
	if err != nil {
		t.Fatalf("seal large: %v", err)
	}
	if len(small.Content) != len(large.Content) {
		t.Fatalf("ciphertext sizes differ: %d vs %d", len(small.Content), len(large.Content))
	}
	if _, err := sealSettingsSection(key, make([]byte, settingsSectionPlainSize)); err == nil {
		t.Fatal("expected an error for a payload larger than the section")
	}
}

func TestSettingsSectionSurvivesDuressObliteration(t *testing.T) {
	payload := []byte(`{"net":"i2p"}`)
	path, _ := newSettingsTestFile(t, payload)

	u, ok, err := LoadAndUnlock(path, "pf", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	if err := ObliterateOtherSlots(u.Container, u.Idx); err != nil {
		t.Fatalf("ObliterateOtherSlots: %v", err)
	}
	if err := WriteSlotContainer(path, u.Container); err != nil {
		t.Fatalf("WriteSlotContainer: %v", err)
	}
	reopened, ok, err := LoadAndUnlock(path, "pf", "duress-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock after obliteration: ok=%v err=%v", ok, err)
	}
	got, err := reopened.Settings()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Settings = %q (err %v), want %q", got, err, payload)
	}
}

func TestSettingsReachableAfterPromoteAndAddIdentity(t *testing.T) {
	payload := []byte(`{"bridges_enabled":true}`)
	path, u := newSettingsTestFile(t, payload)

	bob, err := New("bob")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := u.AddRealIdentity("bob-pw", "net-pw", bob); err != nil {
		t.Fatalf("AddRealIdentity: %v", err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	b, ok, err := LoadAndUnlock(path, "pf", "bob-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock(bob): ok=%v err=%v", ok, err)
	}
	if got, err := b.Settings(); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Settings(bob) = %q (err %v), want %q", got, err, payload)
	}

	promoted, err := b.PromoteDuress()
	if err != nil {
		t.Fatalf("PromoteDuress: %v", err)
	}
	if got, err := promoted.Settings(); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Settings(promoted) = %q (err %v), want %q", got, err, payload)
	}
}
