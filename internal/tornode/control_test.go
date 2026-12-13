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

package tornode

import (
	"bufio"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
)

// fakeControl is a control connection over TCP to a server answering
// every GETINFO at once, so that replies queue up as with a real Tor.
func fakeControl(t *testing.T) *control.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		r := bufio.NewReader(server)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			key := strings.TrimSpace(strings.TrimPrefix(line, "GETINFO "))
			if _, err := server.Write([]byte("250-" + key + "=x\r\n250 OK\r\n")); err != nil {
				return
			}
		}
	}()
	return control.NewConn(textproto.NewConn(client))
}

// TestControlRequestsSerialized: the node's control requests issued
// concurrently all complete; on a bare control.Conn two of them can
// deadlock, each waiting for what the other holds.
func TestControlRequestsSerialized(t *testing.T) {
	n := &Node{t: &tor.Tor{Control: fakeControl(t)}}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				switch (g + i) % 3 {
				case 0:
					n.HasCircuits()
				case 1:
					n.SocksAddr() //nolint:errcheck // the fake reply is not an address
				default:
					n.closeJoinedRendCircuits("x", "") //nolint:errcheck
				}
			}
		}(g)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("concurrent control requests deadlocked")
	}
}

// TestUploadWaiter: a waiter registered before the service is added ends
// at the first descriptor stored, with an error once every upload it saw
// failed or the event connection closed, at once when there is no event
// connection; other services and fetches of the descriptor do not count.
func TestUploadWaiter(t *testing.T) {
	outcome := func(w *uploadWaiter) (error, bool) {
		select {
		case err := <-w.done:
			return err, true
		default:
			return nil, false
		}
	}

	h := newTorHealth()
	h.addService("abc")
	w := h.waitUpload("abc")
	h.observe(desc("UPLOAD", "abc", "d1"))
	h.observe(desc("UPLOAD", "other", "d1"))
	h.observe(desc("UPLOADED", "other", "d1"))
	h.observe(desc("REQUESTED", "abc", "d9"))
	h.observe(desc("FAILED", "abc", "d9"))
	if _, ok := outcome(w); ok {
		t.Fatal("ended by another service or by a fetch")
	}
	h.observe(desc("UPLOADED", "abc", "d1"))
	if err, ok := outcome(w); !ok || err != nil {
		t.Fatalf("stored descriptor: ended %v, err %v", ok, err)
	}

	w = h.waitUpload("abc")
	h.observe(desc("UPLOAD", "abc", "d1"))
	h.observe(desc("UPLOAD", "abc", "d2"))
	h.observe(desc("FAILED", "abc", "d1"))
	if _, ok := outcome(w); ok {
		t.Fatal("ended with an upload still pending")
	}
	h.observe(desc("FAILED", "abc", "d2"))
	if err, ok := outcome(w); !ok || err == nil {
		t.Fatalf("every upload failed: ended %v, err %v", ok, err)
	}

	w = h.waitUpload("abc")
	h.eventsLost()
	if err, ok := outcome(w); !ok || err == nil {
		t.Fatalf("event connection closed: ended %v, err %v", ok, err)
	}
	if err, ok := outcome(h.waitUpload("abc")); !ok || err == nil {
		t.Fatalf("registered after the close: ended %v, err %v", ok, err)
	}

	h = newTorHealth()
	h.noEvents = true
	if err, ok := outcome(h.waitUpload("abc")); !ok || err != nil {
		t.Fatalf("no event connection: ended %v, err %v", ok, err)
	}
}
