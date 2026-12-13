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
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestMemberDangerKnockRetried: the member_danger knock reaches a device
// whose address is not reachable on the first attempts.
func TestMemberDangerKnockRetried(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	var attempts atomic.Int32
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if attempts.Add(1) <= 2 {
			return nil, errors.New("circuit not ready")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if err := postKnockBody(dial, "peer.onion", "sealed", 2*time.Second, 10*time.Millisecond, 5*time.Second); err != nil {
		t.Fatalf("postKnockBody: %v", err)
	}
	if n := attempts.Load(); n != 3 {
		t.Errorf("%d attempts, want 3", n)
	}
	if s, _ := got.Load().(string); !strings.Contains(s, "sealed") {
		t.Errorf("device received %q, want the sealed body", s)
	}
}

// TestMemberDangerKnockGivesUp: past the window an unreachable device
// ends the retries with an error.
func TestMemberDangerKnockGivesUp(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unreachable") }
	start := time.Now()
	if err := postKnockBody(dial, "peer.onion", "sealed", time.Second, 10*time.Millisecond, 100*time.Millisecond); err == nil {
		t.Fatal("postKnockBody succeeded toward an unreachable device")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %v, want about the 100ms window", d)
	}
}
