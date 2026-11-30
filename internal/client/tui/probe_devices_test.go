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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"neutrino/internal/shared"
)

// TestProbeSendsRootRotateToEveryDevice: a contact with two valid
// devices at different addresses and a substitution of this identity's
// root still to confirm: the probe cycle sends root_rotate to the second
// device's own address, even with the contact's main address unreachable.
func TestProbeSendsRootRotateToEveryDevice(t *testing.T) {
	var mu sync.Mutex
	knocks := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		knocks[r.Host]++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "main.onion") {
			return nil, errors.New("unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	myPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		dialTor:       dial,
		myUsername:    "alice",
		myIdentityPub: myPub,
		sealKnockFn:   func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil },
		contacts: []ContactInfo{{
			Username:    "bob",
			IdentityPub: bobPub,
			NetAddr:     "main.onion",
		}},
		contactAddresses:     func([]byte) []string { return []string{"main.onion", "second.onion"} },
		rootRotationPending:  func() ([][]byte, [][]byte) { return [][]byte{bobPub}, nil },
		probeContactsTimeout: 5 * time.Second,
		knockHttpTimeout:     5 * time.Second,
		probeRetryCount:      1,
	}
	msg := m.probeContacts(0, true)()
	if r, ok := msg.(probeResultMsg); !ok || len(r.results) != 1 || r.results[0].online {
		t.Fatalf("probe result %+v: want bob offline at the main address", msg)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := knocks["second.onion"]
		mu.Unlock()
		if got > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("root_rotate never sent to the second device")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestProbeTimeoutCountsUnreachable: a contact whose dial outlasts the
// cycle's timeout (a dead onion on Tor) is reported unreachable, never
// left out of the results.
func TestProbeTimeoutCountsUnreachable(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-release // ignores ctx, as a Tor dial that does not honour it
		return nil, errors.New("closed")
	}
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	myPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		dialTor:              dial,
		myUsername:           "alice",
		myIdentityPub:        myPub,
		sealKnockFn:          func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil },
		contacts:             []ContactInfo{{Username: "bob", IdentityPub: bobPub, NetAddr: "dead.onion"}},
		rootRotationPending:  func() ([][]byte, [][]byte) { return nil, nil },
		probeContactsTimeout: 200 * time.Millisecond,
		knockHttpTimeout:     time.Second,
		probeRetryCount:      1,
	}
	msg := m.probeContacts(0, false)()
	r, ok := msg.(probeResultMsg)
	if !ok || len(r.results) != 1 || r.results[0].online || !bobPub.Equal(ed25519.PublicKey(r.results[0].netPub)) {
		t.Fatalf("probe result %+v: want bob unreachable", msg)
	}
}
