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
	"sync"
	"time"

	"neutrino/internal/tornode"
)

// StallShowAfter is how long the bootstrap percentage must stay unchanged
// before a StallWatch starts reporting it.
const StallShowAfter = 10 * time.Second

// StallTimeout returns how long the bootstrap of kind with cfg may stay
// at the same percentage before Tor is restarted from scratch
// (tornode.StartTorReady), 0 where no such restart applies: I2P, and Tor
// with two bridge sets (tornode.StartTorBridges, a timeout per set).
func StallTimeout(kind Kind, cfg StartConfig) time.Duration {
	if kind != KindTor {
		return 0
	}
	if cfg.Bridges != nil && len(cfg.Bridges.Lines) > 0 && cfg.BridgesFallback != nil && len(cfg.BridgesFallback.Lines) > 0 {
		return 0
	}
	return tornode.DefaultBootstrapStallTimeout
}

// StallWatch tells a bootstrap screen how long the percentage has been
// still and how long until the automatic restart: once a second, while
// the percentage has been unchanged for at least StallShowAfter, it calls
// onTick with the time stalled and the time left; once the percentage
// moves again (or the watch stops) it calls onTick(0, 0) to clear what
// was shown.
type StallWatch struct {
	mu      sync.Mutex
	timeout time.Duration
	onTick  func(stalled, left time.Duration)
	last    int
	since   time.Time
	shown   bool
	stopped bool
	stop    chan struct{}
	once    sync.Once
	now     func() time.Time
}

// NewStallWatch starts a StallWatch for a restart after timeout; with
// timeout 0 it never reports anything. Stop ends it.
func NewStallWatch(timeout time.Duration, onTick func(stalled, left time.Duration)) *StallWatch {
	w := &StallWatch{timeout: timeout, onTick: onTick, last: -1, stop: make(chan struct{}), now: time.Now}
	w.since = w.now()
	if timeout > 0 {
		go w.run()
	}
	return w
}

func (w *StallWatch) run() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
			w.tick()
		}
	}
}

// tick reports the current state, see StallWatch.
func (w *StallWatch) tick() {
	w.mu.Lock()
	stalled := w.now().Sub(w.since)
	if w.stopped || stalled < StallShowAfter {
		w.mu.Unlock()
		return
	}
	left := w.timeout - stalled
	if left < 0 {
		left = 0
	}
	w.shown = true
	w.mu.Unlock()
	w.onTick(stalled.Truncate(time.Second), left.Round(time.Second))
}

// Progress records a bootstrap percentage: a change restarts the count
// and clears what was shown.
func (w *StallWatch) Progress(pct int) {
	w.mu.Lock()
	if pct == w.last {
		w.mu.Unlock()
		return
	}
	w.last = pct
	w.resetLocked()
}

// Restarted records that Tor was restarted from scratch: the count
// starts again, as for a new percentage.
func (w *StallWatch) Restarted() {
	w.mu.Lock()
	w.last = -1
	w.resetLocked()
}

// resetLocked restarts the count and unlocks w.mu, then clears what was
// shown, outside the lock.
func (w *StallWatch) resetLocked() {
	w.since = w.now()
	wasShown := w.shown
	w.shown = false
	w.mu.Unlock()
	if wasShown {
		w.onTick(0, 0)
	}
}

// Stop ends the watch and clears what was shown.
func (w *StallWatch) Stop() {
	w.once.Do(func() { close(w.stop) })
	w.mu.Lock()
	w.stopped = true
	wasShown := w.shown
	w.shown = false
	w.mu.Unlock()
	if wasShown {
		w.onTick(0, 0)
	}
}
