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
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// roundTripFunc lets a test decide each request's outcome.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingClient fails the first fails requests with errLookup, then
// answers 202.
func failingClient(fails int32, calls *atomic.Int32) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) <= fails {
			return nil, errLookup
		}
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
}

var errLookup = errors.New("sam: naming lookup failed")

// TestPostUntilRetriesPastThreeAttempts: fast failures beyond the third
// attempt still end in a delivery while the deadline allows it.
func TestPostUntilRetriesPastThreeAttempts(t *testing.T) {
	var calls atomic.Int32
	resp, err := postUntil(context.Background(), failingClient(5, &calls), "http://peer/knock", "x", time.Millisecond, time.Now().Add(5*time.Second))
	if err != nil {
		t.Fatalf("postUntil: %v, want delivery after 5 failures", err)
	}
	resp.Body.Close()
	if n := calls.Load(); n != 6 {
		t.Errorf("attempts = %d, want 6", n)
	}
}

// TestPostUntilStopsAtDeadline: a peer that never answers ends with the
// last transport error once the deadline has passed.
func TestPostUntilStopsAtDeadline(t *testing.T) {
	var calls atomic.Int32
	start := time.Now()
	_, err := postUntil(context.Background(), failingClient(1<<30, &calls), "http://peer/knock", "x", 10*time.Millisecond, time.Now().Add(200*time.Millisecond))
	if !errors.Is(err, errLookup) {
		t.Fatalf("err = %v, want the transport error", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("returned after %s, want shortly after the 200ms deadline", d)
	}
	if calls.Load() < 2 {
		t.Errorf("attempts = %d, want retries before the deadline", calls.Load())
	}
}

// TestPostUntilStopsOnCancel: a cancelled ctx (room closed) stops the
// retries with ctx's error.
func TestPostUntilStopsOnCancel(t *testing.T) {
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := postUntil(ctx, failingClient(1<<30, &calls), "http://peer/knock", "x", 20*time.Millisecond, time.Now().Add(time.Minute))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
