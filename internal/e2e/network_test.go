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

//go:build neutrino_agent

package e2e

import "testing"

// TestNetTorRestart: /net-tor-restart restarts the network without
// leaving; afterwards alice is reachable at the same address: bob opens a
// room with her and they exchange messages both ways. On I2P the command
// only reports that it is not available.
func TestNetTorRestart(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)

	from := alice.LineCount("Console")
	alice.Send("/net-tor-restart")
	if e2eNet == "i2p" {
		alice.Wait("Console", `restarting the network is available on Tor only`, from, shortWait)
		return
	}
	alice.Wait("Console", `Restarting Tor: open connections drop and reopen on their own`, from, shortWait)
	alice.Wait("Console", `Tor restarted, hidden service published again`, from, longWait)

	room := OpenRoom(bob, alice)
	exchangeMessage(t, bob, alice, room, "after the restart")
	exchangeMessage(t, alice, bob, room, "still here")
}

// TestNetDisconnectConnect: /net-disconnect closes the rooms and stops
// the network, the network commands are refused until /net-connect
// opens the connection popup and Enter connects again; then a room
// works as before.
func TestNetDisconnectConnect(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	room := OpenRoom(bob, alice)
	exchangeMessage(t, bob, alice, room, "before disconnecting")

	from := alice.LineCount("Console")
	alice.Send("/net-disconnect")
	alice.Wait("Console", `disconnected: Tor/I2P stopped, rooms closed`, from, shortWait)
	alice.Send("/grp-invite bob")
	alice.Wait("Console", `not connected: use /net-connect`, from, shortWait)

	alice.Send("/net-connect")
	alice.WaitScreen(`Connection`, shortWait)
	alice.Key("enter")
	alice.Wait("Console", `Ready! Listening on`, from, longWait)

	room = OpenRoom(bob, alice)
	exchangeMessage(t, bob, alice, room, "after connecting again")
	exchangeMessage(t, alice, bob, room, "reply")
}
