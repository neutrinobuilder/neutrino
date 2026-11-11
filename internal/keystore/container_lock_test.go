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
	"errors"
	"sync"
	"testing"
)

// TestObliterateAllButDuressRefusesLaterSaves: once a session's slots are
// obliterated, no save through it reseals its slot, and the real
// password no longer opens the file.
func TestObliterateAllButDuressRefusesLaterSaves(t *testing.T) {
	path, u := newSettingsTestFile(t, []byte(`{}`))
	if err := u.ObliterateAllButDuressAndWrite(path); err != nil {
		t.Fatalf("ObliterateAllButDuressAndWrite: %v", err)
	}
	if err := u.SaveSlot(path); !errors.Is(err, errSlotObliterated) {
		t.Fatalf("SaveSlot after obliteration: err = %v, want errSlotObliterated", err)
	}
	if err := u.SaveSettings(path, []byte(`{}`)); !errors.Is(err, errSlotObliterated) {
		t.Fatalf("SaveSettings after obliteration: err = %v, want errSlotObliterated", err)
	}
	if _, ok, _ := LoadAndUnlock(path, "pf", "real-pw"); ok {
		t.Fatal("the real password still opens the file after obliteration")
	}
	if _, ok, err := LoadAndUnlock(path, "pf", "duress-pw"); err != nil || !ok {
		t.Fatalf("duress no longer opens the file: ok=%v err=%v", ok, err)
	}
}

// TestContainerConcurrentAccess: saves, settings, password checks and a
// duress rewrap running together on one container (run with -race).
func TestContainerConcurrentAccess(t *testing.T) {
	path, u := newSettingsTestFile(t, []byte(`{}`))
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				f()
			}
		}()
	}
	run(func() { _ = u.SaveSlot(path) })
	run(func() { _ = u.SaveSettings(path, []byte(`{"message_ttl":"1m"}`)) })
	run(func() { _, _ = u.Settings() })
	run(func() { _ = u.CandidateIsDuressPassword("duress-pw") })
	run(func() { _ = u.RewrapDuress("duress-pw2") })
	wg.Wait()
	if _, ok, err := LoadAndUnlock(path, "pf", "duress-pw2"); err != nil || !ok {
		t.Fatalf("duress rewrap lost: ok=%v err=%v", ok, err)
	}
	if _, ok, err := LoadAndUnlock(path, "pf", "real-pw"); err != nil || !ok {
		t.Fatalf("real identity lost: ok=%v err=%v", ok, err)
	}
}
