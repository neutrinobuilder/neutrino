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

package chat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"neutrino/internal/client"
	"neutrino/internal/shared"
)

// TestRunWithReconnectStopsWhenRemoved: the host closes the connection
// of a member it removed (close reason shared.CloseBanned): the room is
// not reconnected, its delivery queue is emptied, nobody is shown online
// and OnNotMember is told, as tui.go leaveRemovedRoom.
func TestRunWithReconnectStopsWhenRemoved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		var v map[string]any
		_ = wsjson.Read(r.Context(), conn, &v)
		_ = conn.Close(websocket.StatusPolicyViolation, shared.CloseBanned)
	}))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	cli := client.New("127.0.0.1", 0, "carol", "g1", false, client.DeviceAuth{})
	cli.Conn = conn
	cli.RegisterUser("uid-alice", "alice", testPub("alice"))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r := &RoomState{Cli: cli, Ctx: ctx, GroupID: "g1", MyUsername: "carol", MyKey: testKey("carol")}
	r.addOnline(testKey("alice"))
	removed := make(chan struct{}, 1)
	r.OnNotMember = func() { removed <- struct{}{} }
	if _, err := cli.Send(ctx, "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}

	done := make(chan struct{})
	go func() { r.RunWithReconnect(); close(done) }()
	select {
	case <-removed:
	case <-time.After(5 * time.Second):
		t.Fatal("OnNotMember not called")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunWithReconnect still running: reconnection started after the removal")
	}
	if n := cli.PendingTotal(); n != 0 {
		t.Fatalf("%d messages still pending", n)
	}
	r.usersMu.Lock()
	online := len(r.online)
	r.usersMu.Unlock()
	if online != 0 {
		t.Fatalf("%d members still shown online", online)
	}
}
