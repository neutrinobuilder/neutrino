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
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/keystore"
	serverhs "neutrino/internal/server"
	"neutrino/internal/shared"
)

// TestDeviceSyncEndpoint covers POST /device-sync: a knock from this same
// identity is accepted even when far larger than POST /knock allows (a
// whole address book), while a foreign tag is dropped with the usual 202
// before the body is ever read and a large knock to POST /knock stays
// refused.
func TestDeviceSyncEndpoint(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := newIdentity(t, "alice")
	stranger := newIdentity(t, "stranger")
	befriend(t, stranger, srv, "stranger", "alice")
	knockCh := make(chan shared.KnockPayload, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		_ = serverhs.RunOnListener(ctx, ln, serverhs.NewRoomRegistry(), keystore.DeviceKeys{KS: srv}, knockCh, serverhs.ServerConfig{})
	}()
	addr := ln.Addr().String()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	// Well beyond POST /knock's limit.
	big := make([]byte, 1_000_000)
	rand.Read(big)
	kp := shared.KnockPayload{
		Type: "device_sync", FromUsername: "alice",
		DeviceSync: &shared.DeviceSyncPayload{SyncData: big},
	}
	envelope := func(from *keystore.Keystore, kp shared.KnockPayload) string {
		env, err := from.SealKnockTo(srv.IdentityPubKey(), srv.OwnAddress(), kp)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}

	if err := client.PostDeviceSync(ctx, dial, "peer", envelope(srv, kp), 5*time.Second); err != nil {
		t.Fatalf("own identity's device_sync refused: %v", err)
	}
	select {
	case p := <-knockCh:
		if p.Type != "device_sync" || len(p.DeviceSync.SyncData) != len(big) {
			t.Fatalf("delivered %q with %d bytes of sync data", p.Type, len(p.DeviceSync.SyncData))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("device_sync never delivered")
	}

	// A foreign tag: same 202, nothing delivered. The body is small: the
	// endpoint answers before reading it.
	if err := client.PostDeviceSync(ctx, dial, "peer", envelope(stranger, shared.KnockPayload{Type: "device_sync"}), 5*time.Second); err != nil {
		t.Fatalf("foreign tag answered differently from an accepted one: %v", err)
	}
	select {
	case p := <-knockCh:
		t.Fatalf("knock with a foreign tag delivered: %q", p.Type)
	case <-time.After(300 * time.Millisecond):
	}

	// A header tag that doesn't match the envelope's own is refused.
	small := envelope(srv, shared.KnockPayload{Type: "device_sync"})
	var parsed shared.KnockEnvelope
	_ = json.Unmarshal([]byte(small), &parsed)
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+shared.DeviceSyncPath, strings.NewReader(small))
	otherTag := append([]byte(nil), parsed.Tag...)
	otherTag[0] ^= 0xff
	req.Header.Set(shared.DeviceSyncTagHeader, base64.StdEncoding.EncodeToString(otherTag))
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("mismatched header tag: status %d, want the same 202 as any foreign tag", resp.StatusCode)
	}

	// The same large knock to POST /knock stays refused.
	resp, err := http.Post("http://"+addr+"/knock", "application/json", strings.NewReader(envelope(srv, kp)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("large knock to /knock: status %d, want 400", resp.StatusCode)
	}
}
