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

package transport

import (
	"testing"
	"time"

	"neutrino/internal/tornode"
)

func TestStallTimeout(t *testing.T) {
	one := &tornode.BridgeConfig{Lines: []string{"obfs4 x"}}
	if StallTimeout(KindTor, StartConfig{}) != tornode.DefaultBootstrapStallTimeout {
		t.Error("Tor without bridges: want the restart timeout")
	}
	if StallTimeout(KindTor, StartConfig{Bridges: one}) != tornode.DefaultBootstrapStallTimeout {
		t.Error("Tor with one bridge set: want the restart timeout")
	}
	if StallTimeout(KindTor, StartConfig{Bridges: one, BridgesFallback: one}) != 0 {
		t.Error("Tor with two bridge sets: want 0")
	}
	if StallTimeout(KindI2P, StartConfig{}) != 0 {
		t.Error("I2P: want 0")
	}
}

// TestStallWatchReportsAndClears: nothing before StallShowAfter, then
// stalled/left, cleared by a new percentage and counted again from it.
func TestStallWatchReportsAndClears(t *testing.T) {
	now := time.Unix(1000, 0)
	type tick struct{ stalled, left time.Duration }
	var got []tick
	w := &StallWatch{timeout: 90 * time.Second, last: -1, stop: make(chan struct{}), now: func() time.Time { return now }}
	w.onTick = func(s, l time.Duration) { got = append(got, tick{s, l}) }
	w.since = now
	w.Progress(55)
	now = now.Add(5 * time.Second)
	w.tick()
	if len(got) != 0 {
		t.Fatalf("reported before %v: %v", StallShowAfter, got)
	}
	now = now.Add(7 * time.Second)
	w.tick()
	if len(got) != 1 || got[0] != (tick{12 * time.Second, 78 * time.Second}) {
		t.Fatalf("after 12s: %v, want stalled 12s left 78s", got)
	}
	w.Progress(55)
	if len(got) != 1 {
		t.Fatalf("same percentage cleared the line: %v", got)
	}
	w.Progress(60)
	if len(got) != 2 || got[1] != (tick{}) {
		t.Fatalf("new percentage: %v, want a clear", got)
	}
	now = now.Add(11 * time.Second)
	w.tick()
	if len(got) != 3 || got[2].stalled != 11*time.Second {
		t.Fatalf("count from the new percentage: %v", got)
	}
	w.Restarted()
	w.Stop()
	if len(got) != 4 || got[3] != (tick{}) {
		t.Fatalf("restart: %v, want a clear", got)
	}
}
