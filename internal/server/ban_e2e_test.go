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

package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"neutrino/internal/client"
	serverhs "neutrino/internal/server"
)

// TestBannedMemberStopsReconnecting: a member the host removes from the
// room (/grp-ban: RemoveMember, KickMember) reads client.ErrNotRoomMember
// on its connection, a new attempt is refused with the same error, and
// ConnectWithRetry gives up at once instead of spending its attempts.
func TestBannedMemberStopsReconnecting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	registry := serverhs.NewRoomRegistry()
	auth := newTestAuth(t)
	identityPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dev := newTestDevice(t)
	registry.AddMember("room-1", identityPub, "carol")
	auth.accept(dev, identityPub)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() {
		_ = serverhs.RunOnListener(ctx, ln, registry, auth, nil, serverhs.ServerConfig{})
	}()
	waitServing(t, "http://"+ln.Addr().String()+"/health")

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	cli := client.New(host, port, "carol", "room-1", false, auth.clientAuth(dev))
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	init, err := cli.ReadMsg(ctx)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	users, _ := init["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("init lists %d users, want 1", len(users))
	}
	userID, _ := users[0].(map[string]any)["user_id"].(string)

	registry.RemoveMember("room-1", identityPub)
	if !registry.KickMember("room-1", userID) {
		t.Fatal("KickMember: carol not connected")
	}
	for {
		_, err := cli.ReadMsg(ctx)
		if err == nil {
			continue
		}
		if !errors.Is(err, client.ErrNotRoomMember) {
			t.Fatalf("read after the ban: want client.ErrNotRoomMember, got %v", err)
		}
		break
	}

	if err := cli.Connect(ctx); !errors.Is(err, client.ErrNotRoomMember) {
		t.Fatalf("Connect after the ban: want client.ErrNotRoomMember, got %v", err)
	}
	start := time.Now()
	if err := cli.ConnectWithRetry(ctx, 5, nil); !errors.Is(err, client.ErrNotRoomMember) {
		t.Fatalf("ConnectWithRetry after the ban: want client.ErrNotRoomMember, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("ConnectWithRetry kept retrying for %v", d)
	}
}
