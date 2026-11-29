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

import "neutrino/internal/client"

// Carry passes the Console, the network tab and the outbound circuit
// state from a TUI to the next one the same process starts: the session
// restarts the TUI on a swap to the decoy identity, or on a trigger with
// nothing left to destroy, and the interface must look like the one
// that was running, never like a fresh start. Owned by the session loop,
// filled by RunTUI on exit, consumed by the next newModel.
type Carry struct {
	held    bool
	swap    bool
	console []chatLine
	tor     []chatLine
	torUp   *bool
}

// ArmSwap marks the held lines as belonging to the identity just
// replaced: the next TUI shows only what client.SwapConsoleLine keeps.
// Without it the lines carry over unchanged (same identity).
func (c *Carry) ArmSwap() { c.swap = true }

// Held reports whether a previous TUI left its lines here: the next TUI
// is a restart, not the first start.
func (c *Carry) Held() bool { return c.held }

// keep stores fm's Console, network tab and outbound circuit state.
func (c *Carry) keep(fm model) {
	*c = Carry{held: true, torUp: fm.torUp}
	if fm.consoleIdx >= 0 && fm.consoleIdx < len(fm.tabs) {
		c.console = fm.tabs[fm.consoleIdx].lines
	}
	if fm.torTabIdx >= 0 && fm.torTabIdx < len(fm.tabs) {
		c.tor = fm.tabs[fm.torTabIdx].lines
	}
}

// consoleLines returns the held Console for a TUI listening on myAddr:
// unchanged without ArmSwap, otherwise only the lines a swap keeps
// (client.SwapConsoleLine), own-address lines rewritten with myAddr.
func (c *Carry) consoleLines(myAddr string) []chatLine {
	if !c.swap {
		return append([]chatLine(nil), c.console...)
	}
	out := make([]chatLine, 0, len(c.console))
	for _, l := range c.console {
		text, ok := client.SwapConsoleLine(l.consoleKind, l.text, l.consoleAddr, myAddr)
		if !ok {
			continue
		}
		l.text = text
		if l.consoleKind == client.ConsoleOwnAddress {
			l.consoleAddr = myAddr
		}
		out = append(out, l)
	}
	return out
}
