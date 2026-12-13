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

import "testing"

// TestSelfConfirmedOnce: OnSelfConfirmed runs once when this device goes
// from to confirm to valid, never for the state found at the start,
// and again for each later confirmation.
func TestSelfConfirmedOnce(t *testing.T) {
	calls := 0
	dc := &Channel{OnSelfConfirmed: func() { calls++ }}

	dc.observeSelf(true)
	if calls != 0 {
		t.Fatalf("valid at the start reported %d times", calls)
	}
	dc.observeSelf(false)
	dc.observeSelf(true)
	dc.observeSelf(true)
	if calls != 1 {
		t.Fatalf("to confirm then valid reported %d times, want 1", calls)
	}
	dc.observeSelf(false)
	dc.observeSelf(true)
	if calls != 2 {
		t.Fatalf("a later confirmation reported %d times in all, want 2", calls)
	}

	fresh := &Channel{OnSelfConfirmed: func() { calls++ }}
	fresh.observeSelf(false)
	fresh.observeSelf(true)
	if calls != 3 {
		t.Fatalf("to confirm at the start then valid not reported (%d)", calls)
	}
}

// TestConfirmHintOnce: OnConfirmHint runs once per sibling while the
// channel runs, however many checks find it.
func TestConfirmHintOnce(t *testing.T) {
	var got []string
	dc := &Channel{OnConfirmHint: func(label string) { got = append(got, label) }}
	label := func(id []byte) string { return string(id) }
	dc.noteHints([][]byte{[]byte("x")}, label)
	dc.noteHints([][]byte{[]byte("x"), []byte("y")}, label)
	dc.noteHints([][]byte{[]byte("y")}, label)
	if len(got) != 2 || got[0] != "x" || got[1] != "y" {
		t.Fatalf("hints %v, want [x y]", got)
	}
}
