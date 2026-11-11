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

package podrevoke

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

func testTarget(t *testing.T, addr string) keystore.PodRevokeTarget {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return keystore.PodRevokeTarget{
		Address:            addr,
		ContactIdentityPub: pub,
		DevicePub:          []byte("device"),
		IdentitySig:        []byte("sig"),
		DHTag:              []byte("tag"),
		FromUsername:       "alice",
		FromIdentityPub:    pub,
	}
}

// fakeNet routes every dial to srv, refusing the first refuse[host]
// dials toward each host and every dial toward a host in offline.
type fakeNet struct {
	mu      sync.Mutex
	srv     string
	refuse  map[string]int
	offline map[string]bool
	dials   map[string]int
}

func (f *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	f.mu.Lock()
	f.dials[host]++
	refused := f.offline[host] || f.dials[host] <= f.refuse[host]
	f.mu.Unlock()
	if refused {
		return nil, errors.New("unreachable")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, f.srv)
}

func withFastRetries(t *testing.T) {
	t.Helper()
	first, max := firstRetryDelay, maxRetryDelay
	firstRetryDelay, maxRetryDelay = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { firstRetryDelay, maxRetryDelay = first, max })
}

// TestDeliverRetriesUntilAnswered: a contact unreachable for its first
// attempts still gets its revoke, another reachable at once too.
func TestDeliverRetriesUntilAnswered(t *testing.T) {
	withFastRetries(t)
	var mu sync.Mutex
	got := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/knock" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		mu.Lock()
		got[strings.Split(r.Host, ":")[0]]++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	fn := &fakeNet{srv: srv.Listener.Addr().String(), refuse: map[string]int{"late.onion": 5}, offline: map[string]bool{}, dials: map[string]int{}}
	targets := []keystore.PodRevokeTarget{testTarget(t, "late.onion"), testTarget(t, "now.onion")}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n := Deliver(ctx, fn.dial, targets); n != 2 {
		t.Fatalf("delivered %d of 2", n)
	}
	if got["late.onion"] != 1 || got["now.onion"] != 1 {
		t.Errorf("each contact must receive exactly one knock: %v", got)
	}
	if fn.dials["late.onion"] != 6 {
		t.Errorf("late.onion dialed %d times, want 6", fn.dials["late.onion"])
	}
}

// TestDeliverStopsAtLimit: a contact never online does not keep
// Deliver past ctx, nor delays the others.
func TestDeliverStopsAtLimit(t *testing.T) {
	withFastRetries(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	fn := &fakeNet{srv: srv.Listener.Addr().String(), refuse: map[string]int{}, offline: map[string]bool{"gone.onion": true}, dials: map[string]int{}}
	targets := []keystore.PodRevokeTarget{testTarget(t, "gone.onion"), testTarget(t, "now.onion")}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if n := Deliver(ctx, fn.dial, targets); n != 1 {
		t.Fatalf("delivered %d, want 1", n)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Deliver returned %v after the limit", elapsed)
	}
	if fn.dials["gone.onion"] < 3 {
		t.Errorf("gone.onion retried only %d times", fn.dials["gone.onion"])
	}
}

// TestDeliverSkipsInvalidTargets: a target missing its address or tag
// is never dialed.
func TestDeliverSkipsInvalidTargets(t *testing.T) {
	bad := testTarget(t, "")
	noTag := testTarget(t, "x.onion")
	noTag.DHTag = nil
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("invalid target dialed")
		return nil, errors.New("no")
	}
	if n := Deliver(context.Background(), dial, []keystore.PodRevokeTarget{bad, noTag}); n != 0 {
		t.Errorf("delivered %d invalid targets", n)
	}
}

func TestLimit(t *testing.T) {
	if Limit(keystore.PodSnapshot{}) != DefaultLimit {
		t.Error("an unset limit must fall back to DefaultLimit")
	}
	if Limit(keystore.PodSnapshot{RetryLimit: time.Minute}) != time.Minute {
		t.Error("the snapshot's limit must be used")
	}
}
