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

package devchan

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type device struct {
	self Self
	peer Peer
}

func newDevice(t *testing.T, id string) device {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, mldsa65.SeedSize)
	rand.Read(seed)
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	mpub, _ := mldsa65.NewKeyFromSeed(&s)
	mpubBytes, err := mpub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return device{
		self: Self{DeviceID: []byte(id), Priv: priv, MLDSASeed: seed},
		peer: Peer{DeviceID: []byte(id), Pub: pub, MLDSAPub: mpubBytes},
	}
}

func lookupOf(peers ...Peer) Lookup {
	return func(id []byte) (Peer, bool) {
		for _, p := range peers {
			if bytes.Equal(p.DeviceID, id) {
				return p, true
			}
		}
		return Peer{}, false
	}
}

type result struct {
	s   *Session
	err error
}

func handshake(t *testing.T, client device, expected Peer, server device, lookup Lookup) (result, result) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { c.Close(); s.Close() })
	srvCh := make(chan result, 1)
	go func() {
		sess, err := Accept(s, server.self, lookup)
		if err != nil {
			s.Close()
		}
		srvCh <- result{sess, err}
	}()
	sess, err := Dial(c, client.self, expected)
	if err != nil {
		c.Close()
	}
	return result{sess, err}, <-srvCh
}

func TestHandshakeAndFrames(t *testing.T) {
	a, b := newDevice(t, "device-a"), newDevice(t, "device-b")
	cli, srv := handshake(t, a, b.peer, b, lookupOf(a.peer))
	if cli.err != nil || srv.err != nil {
		t.Fatalf("handshake: client=%v server=%v", cli.err, srv.err)
	}
	if !bytes.Equal(cli.s.PeerID(), []byte("device-b")) || !bytes.Equal(srv.s.PeerID(), []byte("device-a")) {
		t.Fatal("wrong peer IDs")
	}
	done := make(chan error, 1)
	go func() {
		for _, m := range []string{"one", "two"} {
			if err := cli.s.Send([]byte(m)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for _, want := range []string{"one", "two"} {
		got, err := srv.s.Recv()
		if err != nil || string(got) != want {
			t.Fatalf("Recv = %q, %v; want %q", got, err, want)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go srv.s.Send([]byte("back"))
	if got, err := cli.s.Recv(); err != nil || string(got) != "back" {
		t.Fatalf("Recv (client) = %q, %v", got, err)
	}
}

func TestHandshakeRejectsUnknownClient(t *testing.T) {
	a, b := newDevice(t, "device-a"), newDevice(t, "device-b")
	_, srv := handshake(t, a, b.peer, b, lookupOf())
	if !errors.Is(srv.err, ErrRejected) {
		t.Fatalf("server: %v, want ErrRejected", srv.err)
	}
}

func TestHandshakeRejectsImpostorServer(t *testing.T) {
	a, b, mallory := newDevice(t, "device-a"), newDevice(t, "device-b"), newDevice(t, "device-b")
	// mallory answers with b's DeviceID but its own keys.
	cli, _ := handshake(t, a, b.peer, mallory, lookupOf(a.peer))
	if !errors.Is(cli.err, ErrRejected) {
		t.Fatalf("client: %v, want ErrRejected", cli.err)
	}
}

func TestHandshakeRejectsImpostorClient(t *testing.T) {
	a, b, mallory := newDevice(t, "device-a"), newDevice(t, "device-b"), newDevice(t, "device-a")
	// mallory claims a's DeviceID with its own keys.
	_, srv := handshake(t, mallory, b.peer, b, lookupOf(a.peer))
	if !errors.Is(srv.err, ErrRejected) {
		t.Fatalf("server: %v, want ErrRejected", srv.err)
	}
}

// TestAcceptAdmitUnknownClient: a client not in the server's list is
// admitted with the device keys of its hello only when admit accepts
// them, and the session reports those keys.
func TestAcceptAdmitUnknownClient(t *testing.T) {
	a, b := newDevice(t, "device-a"), newDevice(t, "device-b")
	for _, admit := range []bool{true, false} {
		c, s := net.Pipe()
		srvCh := make(chan result, 1)
		var seen Peer
		go func() {
			sess, err := AcceptAdmit(s, b.self, lookupOf(), func(p Peer) bool { seen = p; return admit })
			if err != nil {
				s.Close()
			}
			srvCh <- result{sess, err}
		}()
		_, cerr := Dial(c, a.self, b.peer)
		if cerr != nil {
			c.Close()
		}
		srv := <-srvCh
		c.Close()
		s.Close()
		if !bytes.Equal(seen.Pub, a.peer.Pub) || !bytes.Equal(seen.MLDSAPub, a.peer.MLDSAPub) {
			t.Fatal("admit did not see the client's device keys")
		}
		if admit && (srv.err != nil || !bytes.Equal(srv.s.Peer().Pub, a.peer.Pub)) {
			t.Fatalf("admitted: %v", srv.err)
		}
		if !admit && !errors.Is(srv.err, ErrRejected) {
			t.Fatalf("not admitted: %v, want ErrRejected", srv.err)
		}
	}
}
