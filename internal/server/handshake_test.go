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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	clienths "neutrino/internal/client"
	"neutrino/internal/keymodel"
	serverhs "neutrino/internal/server"
	"neutrino/internal/shared"
)

type hsResult struct {
	res shared.HandshakeResult
	err error
}

// startHandshakeServer runs DoServerHandshake on every connection with
// auth and the members of members (roomID → identity → label).
func startHandshakeServer(t *testing.T, auth serverhs.RoomAuth, members map[string]map[string]string) (string, chan hsResult) {
	t.Helper()
	ch := make(chan hsResult, 4)
	member := func(roomID string, identityPub []byte) (string, bool) {
		label, ok := members[roomID][string(identityPub)]
		return label, ok
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			ch <- hsResult{err: err}
			return
		}
		defer conn.CloseNow()
		res, err := serverhs.DoServerHandshake(r.Context(), conn, auth, member, nil)
		ch <- hsResult{res, err}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http"), ch
}

func dialWS(t *testing.T, ctx context.Context, url string) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn
}

// TestHandshakeValidMember covers the normal case: a valid device of a
// member enters, both sides derive the same session key, and the host
// learns the member's identity, label and device.
func TestHandshakeValidMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	auth := newTestAuth(t)
	alice := newTestDevice(t)
	aliceID := []byte("alice-identity")
	auth.accept(alice, aliceID)
	url, srvCh := startHandshakeServer(t, auth, map[string]map[string]string{"room-1": {string(aliceID): "alice"}})

	cliRes, err := clienths.DoClientHandshake(ctx, dialWS(t, ctx, url), "room-1", "alice", "", auth.clientAuth(alice))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	srvRes := <-srvCh
	if srvRes.err != nil {
		t.Fatalf("server: %v", srvRes.err)
	}
	if string(cliRes.SessionKey) != string(srvRes.res.SessionKey) {
		t.Fatal("client and server derived different session keys")
	}
	id := alice.ID()
	if string(srvRes.res.IdentityPub) != string(aliceID) || srvRes.res.Label != "alice" || srvRes.res.RoomID != "room-1" || string(srvRes.res.DeviceID) != string(id[:]) {
		t.Fatalf("server result = %+v", srvRes.res)
	}
}

// TestHandshakeRejects covers the refusals: a device the host does not
// accept, a valid device of an identity that is not a member of the room,
// and a member entering a room it was not invited to.
func TestHandshakeRejects(t *testing.T) {
	auth := newTestAuth(t)
	alice := newTestDevice(t)
	aliceID := []byte("alice-identity")
	auth.accept(alice, aliceID)
	stranger := newTestDevice(t)
	bob := newTestDevice(t)
	auth.accept(bob, []byte("bob-identity"))
	members := map[string]map[string]string{"room-1": {string(aliceID): "alice"}, "room-2": {}}
	for _, tc := range []struct {
		name string
		dev  *keymodel.DeviceKey
		room string
		code shared.HandshakeErrorCode
	}{
		{"unknown device", stranger, "room-1", shared.ErrUnknownIdentity},
		{"not a member", bob, "room-1", shared.ErrNotMember},
		{"other room", alice, "room-2", shared.ErrNotMember},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			url, srvCh := startHandshakeServer(t, auth, members)
			if _, err := clienths.DoClientHandshake(ctx, dialWS(t, ctx, url), tc.room, "x", "", auth.clientAuth(tc.dev)); err == nil {
				t.Fatal("the client entered")
			}
			srvRes := <-srvCh
			if srvRes.err == nil || !strings.Contains(srvRes.err.Error(), string(tc.code)) {
				t.Fatalf("server error = %v, want %s", srvRes.err, tc.code)
			}
		})
	}
}

// TestHandshakeClientRejectsInvalidHost verifies that the client refuses a
// room whose answering device is not a valid device of the host's
// identity (decision 76: a member enters only rooms hosted by a valid
// device).
func TestHandshakeClientRejectsInvalidHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	auth := newTestAuth(t)
	alice := newTestDevice(t)
	aliceID := []byte("alice-identity")
	auth.accept(alice, aliceID)
	url, _ := startHandshakeServer(t, auth, map[string]map[string]string{"room-1": {string(aliceID): "alice"}})
	ca := auth.clientAuth(alice)
	ca.VerifyHost = func(keymodel.DevicePub) bool { return false }
	_, err := clienths.DoClientHandshake(ctx, dialWS(t, ctx, url), "room-1", "alice", "", ca)
	if !errors.Is(err, clienths.ErrInvalidServerSig) {
		t.Fatalf("client error = %v, want ErrInvalidServerSig", err)
	}
}

// helloFor builds a ClientHello signed by dev for room-1, for the tests
// that alter it before sending.
func helloFor(t *testing.T, dev *keymodel.DeviceKey) shared.ClientHello {
	t.Helper()
	nonce, _ := shared.RandomBytes(32)
	sessionPub, _ := shared.RandomBytes(32)
	dk, err := mlkemKey()
	if err != nil {
		t.Fatal(err)
	}
	kemPub := dk.EncapsulationKey().Bytes()
	sig := dev.Sign(keymodel.ClientHelloMsg("room-1", nonce, sessionPub, kemPub, "", "alice"))
	devJSON, _ := json.Marshal(dev.Public())
	sigJSON, _ := json.Marshal(sig)
	return shared.ClientHello{
		Version: shared.HandshakeVersion, RoomID: "room-1", NonceClient: nonce, SessionPub: sessionPub,
		MLKEMPub: kemPub, Username: "alice", Device: devJSON, Sig: sigJSON,
	}
}

// TestHandshakeServerRejectsAlteredHello verifies that every field the
// client sends is covered by its device's signature (here the name and
// the room), and that the hybrid KEM key is mandatory.
func TestHandshakeServerRejectsAlteredHello(t *testing.T) {
	auth := newTestAuth(t)
	alice := newTestDevice(t)
	aliceID := []byte("alice-identity")
	auth.accept(alice, aliceID)
	members := map[string]map[string]string{"room-1": {string(aliceID): "alice"}, "room-2": {string(aliceID): "alice"}}
	for _, tc := range []struct {
		name  string
		alter func(*shared.ClientHello)
		code  shared.HandshakeErrorCode
	}{
		{"name", func(h *shared.ClientHello) { h.Username = "mallory" }, shared.ErrInvalidSignature},
		{"room", func(h *shared.ClientHello) { h.RoomID = "room-2" }, shared.ErrInvalidSignature},
		{"missing ML-KEM", func(h *shared.ClientHello) { h.MLKEMPub = nil }, shared.ErrMissingHybridKEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			url, srvCh := startHandshakeServer(t, auth, members)
			conn := dialWS(t, ctx, url)
			hello := helloFor(t, alice)
			tc.alter(&hello)
			if err := wsjson.Write(ctx, conn, hello); err != nil {
				t.Fatal(err)
			}
			var srvHello shared.ServerHello
			if err := wsjson.Read(ctx, conn, &srvHello); err == nil {
				t.Fatal("the server answered an altered hello")
			}
			srvRes := <-srvCh
			if srvRes.err == nil || !strings.Contains(srvRes.err.Error(), string(tc.code)) {
				t.Fatalf("server error = %v, want %s", srvRes.err, tc.code)
			}
		})
	}
}
