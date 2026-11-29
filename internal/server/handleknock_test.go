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
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"neutrino/internal/keystore"
	serverhs "neutrino/internal/server"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

func newIdentity(t *testing.T, name string) *keystore.Keystore {
	t.Helper()
	ks, err := keystore.New(name)
	if err != nil {
		t.Fatal(err)
	}
	ks.SetNetKind(transport.KindTor)
	return ks
}

// befriend makes a and b contacts of each other from their cards.
func befriend(t *testing.T, a, b *keystore.Keystore, aName, bName string) {
	t.Helper()
	for _, p := range [][2]*keystore.Keystore{{a, b}, {b, a}} {
		card, err := p[1].OwnCard()
		if err != nil {
			t.Fatal(err)
		}
		name := bName
		if p[1] == a {
			name = aName
		}
		c, err := keystore.ContactFromCard(name, "", card, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p[0].AddContact(c)
	}
}

// TestHandleKnockMutualityFilter covers the tag filter: a knock from a
// device of no known identity is discarded with the same 202 as a knock
// processed, a knock from a contact or from this device itself reaches
// knockCh with the sender's identity taken from its checked device, never
// from what the payload declares.
func TestHandleKnockMutualityFilter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	srv := newIdentity(t, "srv")
	known := newIdentity(t, "known")
	stranger := newIdentity(t, "stranger")
	befriend(t, srv, known, "srv", "known")
	befriend(t, stranger, srv, "stranger", "srv2")
	// The stranger knows srv, srv does not know the stranger.
	srv.DeleteContactByPub(stranger.IdentityPubKey())

	knockCh := make(chan shared.KnockPayload, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		_ = serverhs.RunOnListener(ctx, ln, serverhs.NewRoomRegistry(), keystore.DeviceKeys{KS: srv}, knockCh, serverhs.ServerConfig{})
	}()
	url := "http://" + ln.Addr().String() + "/knock"
	post := func(t *testing.T, from *keystore.Keystore, kp shared.KnockPayload) *http.Response {
		t.Helper()
		body, err := from.SealKnockTo(srv.IdentityPubKey(), srv.OwnAddress(), kp)
		if err != nil {
			t.Fatalf("SealKnockTo: %v", err)
		}
		resp, err := http.Post(url, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		return resp
	}

	t.Run("known contact: forwarded", func(t *testing.T) {
		resp := post(t, known, shared.KnockPayload{FromUsername: "known", FromIdentityPub: stranger.IdentityPubKey()})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
		select {
		case p := <-knockCh:
			if p.FromUsername != "known" || !bytes.Equal(p.FromIdentityPub, known.IdentityPubKey()) {
				t.Errorf("delivered %q from %x", p.FromUsername, p.FromIdentityPub)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("knock from a known contact not routed to knockCh")
		}
	})

	t.Run("unknown sender: discarded, same 202, never forwarded", func(t *testing.T) {
		resp := post(t, stranger, shared.KnockPayload{FromUsername: "stranger"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 (same response as a processed knock, must not be distinguishable)", resp.StatusCode)
		}
		select {
		case p := <-knockCh:
			t.Fatalf("knock from an unknown sender routed to knockCh: %+v", p)
		case <-time.After(300 * time.Millisecond):
		}
	})

	t.Run("self-probe: forwarded", func(t *testing.T) {
		resp := post(t, srv, shared.KnockPayload{Type: "self_probe", FromUsername: "self"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
		select {
		case p := <-knockCh:
			if p.Type != "self_probe" {
				t.Errorf("Type = %q, want self_probe", p.Type)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("self-probe not routed to knockCh")
		}
	})

	t.Run("malformed body: bad request", func(t *testing.T) {
		resp, err := http.Post(url, "application/json", strings.NewReader("not json"))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
	})
}
