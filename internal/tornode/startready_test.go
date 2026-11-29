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
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeAttempts replaces StartTor with attempts that report the given
// percentages, one script per attempt, and records closes.
func fakeAttempts(t *testing.T, scripts ...[]int) (closed *int, started *int) {
	t.Helper()
	var mu sync.Mutex
	nc, ns := 0, 0
	origStart, origClose := startAttempt, closeAttempt
	t.Cleanup(func() { startAttempt, closeAttempt = origStart, origClose })
	startAttempt = func(ctx context.Context, cfg StartConfig) (*Node, error) {
		mu.Lock()
		i := ns
		ns++
		mu.Unlock()
		if i >= len(scripts) {
			return nil, errors.New("no more attempts")
		}
		go func() {
			for _, p := range scripts[i] {
				time.Sleep(5 * time.Millisecond)
				cfg.OnProgress(p)
			}
		}()
		return &Node{}, nil
	}
	closeAttempt = func(*Node) {
		mu.Lock()
		nc++
		mu.Unlock()
	}
	return &nc, &ns
}

// A bootstrap stuck below 100% is restarted; the new attempt that
// reaches 100% is returned.
func TestStartTorReadyRestartsStalledBootstrap(t *testing.T) {
	closed, started := fakeAttempts(t, []int{5, 50}, []int{5, 50, 100})
	var stalled []int
	var seen []int
	n, err := StartTorReady(context.Background(), StartConfig{OnProgress: func(p int) { seen = append(seen, p) }}, 200*time.Millisecond, func(at int) { stalled = append(stalled, at) })
	if err != nil || n == nil {
		t.Fatalf("StartTorReady: node %v, err %v", n, err)
	}
	if *started != 2 || *closed != 1 {
		t.Fatalf("started %d, closed %d; want 2 and 1", *started, *closed)
	}
	if len(stalled) != 1 || stalled[0] != 50 {
		t.Fatalf("onRestart got %v, want [50]", stalled)
	}
	if len(seen) != 5 || seen[4] != 100 {
		t.Fatalf("OnProgress got %v", seen)
	}
}

// A bootstrap that keeps advancing is never restarted, however long it
// takes overall.
func TestStartTorReadySlowButAdvancing(t *testing.T) {
	steps := []int{}
	for p := 1; p <= 100; p += 3 {
		steps = append(steps, p)
	}
	steps = append(steps, 100)
	_, started := fakeAttempts(t, steps)
	// 34 steps of 5 ms each: far longer than the 60 ms stall window.
	n, err := StartTorReady(context.Background(), StartConfig{}, 60*time.Millisecond, func(int) { t.Error("restarted while advancing") })
	if err != nil || n == nil || *started != 1 {
		t.Fatalf("node %v, err %v, attempts %d", n, err, *started)
	}
}

// Cancelling ctx stops the wait and closes the attempt.
func TestStartTorReadyContextCancel(t *testing.T) {
	closed, _ := fakeAttempts(t, []int{5})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := StartTorReady(ctx, StartConfig{}, time.Hour, nil)
	if !errors.Is(err, context.DeadlineExceeded) || *closed != 1 {
		t.Fatalf("err %v, closed %d", err, *closed)
	}
}
