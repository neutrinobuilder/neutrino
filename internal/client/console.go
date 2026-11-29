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

package client

import "strings"

// ConsoleKind classifies a Console line by what a swap to the decoy
// identity, with the app running, does with it. Set by the code that
// writes the line, shared by desktop and Android.
type ConsoleKind uint8

const (
	// ConsoleIdentity is a line tied to the identity the session runs
	// with (contacts, rooms, keys, devices, errors about them): removed at
	// a swap. The zero value: a line written without a kind is removed.
	ConsoleIdentity ConsoleKind = iota
	// ConsoleNeutral is a line any identity could have produced (version,
	// components, network start, probe activation, interface toggles,
	// file settings): kept at a swap.
	ConsoleNeutral
	// ConsoleOwnAddress is the line announcing the address the session
	// listens on: rewritten at a swap with the new identity's address,
	// same time and text otherwise.
	ConsoleOwnAddress
)

// ConsoleLine is one Console line with its kind; Addr is the address
// the line shows, set only for ConsoleOwnAddress.
type ConsoleLine struct {
	Text string
	Kind ConsoleKind
	Addr string
}

// SwapConsoleLine returns how a line of kind kind showing text (and
// addr, for ConsoleOwnAddress) must appear after a swap to an identity
// listening on newAddr; false when the line must be removed.
func SwapConsoleLine(kind ConsoleKind, text, addr, newAddr string) (string, bool) {
	switch kind {
	case ConsoleNeutral:
		return text, true
	case ConsoleOwnAddress:
		if addr == "" || newAddr == "" || !strings.Contains(text, addr) {
			return "", false
		}
		return strings.ReplaceAll(text, addr, newAddr), true
	}
	return "", false
}
