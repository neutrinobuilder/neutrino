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
	"strings"
	"testing"
	"time"
)

// TestNoteClock: within the window nothing is said; one contact off
// names that contact, two say this device's clock is wrong, each once.
func TestNoteClock(t *testing.T) {
	ks, _ := New("alice")
	k1, k2 := []byte(strings.Repeat("a", 32)), []byte(strings.Repeat("b", 32))
	now := time.Now().UTC().Unix()
	if _, ok := ks.NoteClock(k1, now+600); ok {
		t.Fatal("warning within the window")
	}
	line, ok := ks.NoteClock(k1, now+3*3600)
	if !ok || !strings.Contains(line, "180") || strings.Contains(line, "your contacts") {
		t.Fatalf("one contact: %q %v", line, ok)
	}
	if _, ok := ks.NoteClock(k1, now+3*3600); ok {
		t.Fatal("same warning twice")
	}
	line, ok = ks.NoteClock(k2, now+3*3600)
	if !ok || !strings.Contains(line, "your contacts") {
		t.Fatalf("two contacts: %q %v", line, ok)
	}
	if _, ok := ks.NoteClock(k1, 0); ok {
		t.Fatal("warning without the contact's clock")
	}
}

// TestClockSuspect: refusing for the time the renewals of two different
// contacts warns once that this device's clock is likely wrong.
func TestClockSuspect(t *testing.T) {
	ks, _ := New("alice")
	got := make(chan int64, 4)
	ks.OnClockSuspect = func(m int64) { got <- m }
	ks.mu.Lock()
	ks.noteClockRefusedLocked([]byte("k1"), -7200)
	ks.mu.Unlock()
	select {
	case <-got:
		t.Fatal("warned with one contact")
	case <-time.After(100 * time.Millisecond):
	}
	ks.mu.Lock()
	ks.noteClockRefusedLocked([]byte("k2"), -7200)
	ks.noteClockRefusedLocked([]byte("k3"), -7200)
	ks.mu.Unlock()
	select {
	case m := <-got:
		if m != 120 {
			t.Fatalf("minutes %d", m)
		}
	case <-time.After(time.Second):
		t.Fatal("no warning with two contacts")
	}
	select {
	case <-got:
		t.Fatal("warned twice")
	case <-time.After(100 * time.Millisecond):
	}
}
