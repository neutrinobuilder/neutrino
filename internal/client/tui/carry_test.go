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

package tui

import (
	"strings"
	"testing"

	"neutrino/internal/client"
)

// TestCarryAcrossSwap: after a swap to the decoy the new TUI keeps the
// neutral Console lines, rewrites the own-address line with the decoy's
// address at the same time, drops every line tied to the old identity,
// keeps the network tab and the outbound circuit state.
func TestCarryAcrossSwap(t *testing.T) {
	up := true
	old := model{
		consoleIdx: 0,
		torTabIdx:  1,
		torUp:      &up,
		tabs: []*roomTab{
			{isConsole: true, lines: []chatLine{
				{text: "neutrino v1", consoleKind: client.ConsoleNeutral},
				{text: "12:00 [3/3] Ready! Listening on real.onion (0s)", consoleKind: client.ConsoleOwnAddress, consoleAddr: "real.onion"},
				{text: "contact added: bob"},
				{text: "12:05 Probe activation", consoleKind: client.ConsoleNeutral},
			}},
			{isTor: true, lines: []chatLine{{text: "[notice] Bootstrapped 100%"}}},
		},
	}
	c := &Carry{}
	c.keep(old)
	c.ArmSwap()

	m := newModel(TUIParams{MyAddr: "decoy.onion", Carry: c, TorLogCh: make(chan string)})
	var got []string
	for _, l := range m.tabs[m.consoleIdx].lines {
		got = append(got, l.text)
	}
	want := []string{"neutrino v1", "12:00 [3/3] Ready! Listening on decoy.onion (0s)", "12:05 Probe activation"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Console after swap = %q, want %q", got, want)
	}
	if tor := m.tabs[m.torTabIdx].lines; len(tor) != 1 || tor[0].text != "[notice] Bootstrapped 100%" {
		t.Fatalf("network tab after swap = %+v, want the old log", tor)
	}
	if m.torUp == nil || !*m.torUp {
		t.Fatal("outbound circuit state not carried over")
	}
	if c.Held() {
		t.Fatal("carry still held after the new TUI took its lines")
	}
}

// TestCarryWithoutSwapKeepsEverything: a restart without a swap (a
// trigger with nothing left to destroy) keeps every Console line.
func TestCarryWithoutSwapKeepsEverything(t *testing.T) {
	old := model{consoleIdx: 0, torTabIdx: -1, tabs: []*roomTab{{isConsole: true, lines: []chatLine{
		{text: "contact added: bob"}, {text: "neutrino v1", consoleKind: client.ConsoleNeutral},
	}}}}
	c := &Carry{}
	c.keep(old)
	m := newModel(TUIParams{MyAddr: "decoy.onion", Carry: c})
	if n := len(m.tabs[m.consoleIdx].lines); n != 2 {
		t.Fatalf("Console after a restart without swap has %d lines, want 2", n)
	}
}
