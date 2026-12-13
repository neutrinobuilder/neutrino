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
	"fmt"
	"strings"
	"testing"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// TestRoomErrNotMemberNoReconnect: a room whose host removed us
// (client.ErrNotRoomMember) is not reconnected, its delivery queue is
// emptied, nobody is shown online and the Console says why.
func TestRoomErrNotMemberNoReconnect(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "carol", "g-room", false, client.DeviceAuth{})
	conn, _ := newCapturingTestWSConnTUI(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", []byte("alice-identity-key-32-bytes-long"))
	if _, err := cli.Send(context.Background(), "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	room := &roomTab{name: "room", groupID: "g-room", cli: cli, ctx: context.Background(), online: []shared.HexKey{"me", "alice"}}
	m := model{
		tabs:       []*roomTab{{isConsole: true}, room},
		consoleIdx: 0,
		torTabIdx:  -1,
		pingTabIdx: -1,
	}
	_, cmd := m.Update(roomErrMsg{idx: 1, err: fmt.Errorf("read: %w", client.ErrNotRoomMember), gen: room.pingGen})
	if cmd != nil {
		t.Fatal("reconnection started after the removal")
	}
	if room.reconnecting || len(room.online) != 0 {
		t.Fatalf("reconnecting=%v online=%v", room.reconnecting, room.online)
	}
	if n := cli.PendingTotal(); n != 0 {
		t.Fatalf("%d messages still pending", n)
	}
	want := fmt.Sprintf(i18n.T("tui.err_not_room_member"), "room")
	lines := m.tabs[0].lines
	if len(lines) == 0 || !strings.Contains(lines[len(lines)-1].text, want) {
		t.Fatalf("Console does not say %q: %v", want, lines)
	}
}
