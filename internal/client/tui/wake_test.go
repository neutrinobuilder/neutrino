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
	"context"
	"testing"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/shared"
)

func wakeTestModel(lastActivity time.Time) *model {
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	ctx, cancel := context.WithCancel(context.Background())
	return &model{
		tabs: []*roomTab{
			{isConsole: true},
			{name: "room", groupID: "g-room", cli: cli, ctx: ctx, cancel: cancel, lastActivityAt: lastActivity},
		},
		consoleIdx: 0,
		torTabIdx:  -1,
		pingTabIdx: -1,
	}
}

// A wake arriving while frames are flowing on the room is ignored: it
// was sent before the connection came up.
func TestWakeIgnoredOnActiveRoom(t *testing.T) {
	m := wakeTestModel(time.Now())
	nm, _ := m.Update(knockMsg(shared.KnockPayload{Type: "wake", GroupID: "g-room"}))
	if nm.(model).tabs[1].reconnecting {
		t.Fatal("wake on a room with a recent frame started a reconnect")
	}
}

// A wake on a room silent for wakeScanInterval reconnects it.
func TestWakeReconnectsSilentRoom(t *testing.T) {
	m := wakeTestModel(time.Now().Add(-wakeScanInterval - time.Second))
	nm, _ := m.Update(knockMsg(shared.KnockPayload{Type: "wake", GroupID: "g-room"}))
	if !nm.(model).tabs[1].reconnecting {
		t.Fatal("wake on a silent room did not start a reconnect")
	}
}

// A wake arriving while the first connection to the room is still under
// way (the host sent it before seeing us join) leaves that connection
// alone: restarting it would drop the session the host just accepted.
func TestWakeIgnoredDuringFirstJoin(t *testing.T) {
	m := wakeTestModel(time.Now().Add(-wakeScanInterval - time.Second))
	m.tabs[1].awaitingJoin = true
	ctx := m.tabs[1].ctx
	nm, _ := m.Update(knockMsg(shared.KnockPayload{Type: "wake", GroupID: "g-room"}))
	if nm.(model).tabs[1].reconnecting || ctx.Err() != nil {
		t.Fatal("wake during the first join restarted the connection")
	}
}
