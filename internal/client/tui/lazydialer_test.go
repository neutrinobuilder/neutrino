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
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// TestLazyIsolatedDialerBuildsOnFirstDialOnly: wrapping must not build
// the isolated dialer (a blocking SAM session on I2P); the first dial
// builds it with the wrapper's ctx and token, later and concurrent dials
// reuse it.
func TestLazyIsolatedDialerBuildsOnFirstDialOnly(t *testing.T) {
	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "join")
	errDial := errors.New("dialed")
	var builds, dials atomic.Int32
	build := func(bctx context.Context, token string) func(context.Context, string, string) (net.Conn, error) {
		builds.Add(1)
		if bctx.Value(ctxKey{}) != "join" {
			t.Error("build did not receive the wrapper's ctx")
		}
		if token != "group-1" {
			t.Errorf("build token = %q, want group-1", token)
		}
		return func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errDial
		}
	}

	dial := lazyIsolatedDialer(ctx, build, "group-1")
	if n := builds.Load(); n != 0 {
		t.Fatalf("builds after wrapping = %d, want 0", n)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := dial(context.Background(), "tcp", "peer:80"); !errors.Is(err, errDial) {
				t.Errorf("dial err = %v, want the built dialer's", err)
			}
		}()
	}
	wg.Wait()
	if n := builds.Load(); n != 1 {
		t.Errorf("builds = %d, want 1", n)
	}
	if n := dials.Load(); n != 8 {
		t.Errorf("dials = %d, want 8", n)
	}
}
