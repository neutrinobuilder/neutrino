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
	"testing"
	"time"

	"github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
)

func circ(status, purpose string) control.Event {
	return &control.CircuitEvent{Status: status, Purpose: purpose}
}

func desc(action, addr, hsdir string) control.Event {
	return &control.HSDescEvent{Action: action, Address: addr, HSDir: hsdir}
}

// TestHealthBuildsFailing: three new circuits failing in a row mean Tor
// no longer builds circuits; one built clears it; failed client
// circuits to an onion service do not count.
func TestHealthBuildsFailing(t *testing.T) {
	h := newTorHealth()
	for i := 0; i < 5; i++ {
		h.observe(circ("FAILED", "HS_CLIENT_INTRO"))
	}
	if h.buildsFailing() {
		t.Fatal("failed client circuits to a service counted")
	}
	h.observe(circ("FAILED", "GENERAL"))
	h.observe(circ("FAILED", "HS_VANGUARDS"))
	if h.buildsFailing() {
		t.Fatal("failing after two failures")
	}
	h.observe(circ("FAILED", "HS_SERVICE_INTRO"))
	if !h.buildsFailing() {
		t.Fatal("three failures in a row not detected")
	}
	h.observe(circ("BUILT", "GENERAL"))
	if h.buildsFailing() {
		t.Fatal("a built circuit must clear the failures")
	}
}

// TestHealthServicesUp: up once published; down after three
// introduction point circuits failing in a row or a whole round of
// uploads failing; a failed fetch of our own descriptor does not count.
func TestHealthServicesUp(t *testing.T) {
	h := newTorHealth()
	h.addService("abc")
	if h.servicesUp() {
		t.Fatal("up before any publication")
	}
	h.servicePublished()
	if !h.servicesUp() {
		t.Fatal("not up once published")
	}

	for i := 0; i < failStreak; i++ {
		h.observe(circ("FAILED", "HS_SERVICE_INTRO"))
		h.observe(circ("BUILT", "GENERAL"))
	}
	if h.servicesUp() {
		t.Fatal("introduction points failing in a row not detected")
	}
	h.observe(circ("BUILT", "HS_SERVICE_INTRO"))
	if !h.servicesUp() {
		t.Fatal("an introduction point built must clear the failures")
	}

	for i := 0; i < 10; i++ {
		h.observe(desc("REQUESTED", "abc", "dir"))
		h.observe(desc("FAILED", "abc", "dir"))
	}
	if !h.servicesUp() {
		t.Fatal("failed fetches of our own descriptor counted as failed uploads")
	}
	h.observe(desc("UPLOAD", "other", "d0"))
	h.observe(desc("FAILED", "other", "d0"))
	for i := 0; i < uploadFailStreak; i++ {
		dir := string(rune('a' + i))
		h.observe(desc("UPLOAD", "abc", dir))
		h.observe(desc("FAILED", "abc", dir))
	}
	if h.servicesUp() {
		t.Fatal("a whole round of failed uploads not detected")
	}
	h.observe(desc("UPLOAD", "abc", "z"))
	h.observe(desc("UPLOADED", "abc", "z"))
	if !h.servicesUp() {
		t.Fatal("an upload succeeded must bring the services up again")
	}
}

// TestRestartKeepsLogAndBridges: Restart starts the new process with the
// node's log channel and bridges, drops the dialers of the old one and
// takes the new process's state.
func TestRestartKeepsLogAndBridges(t *testing.T) {
	logCh := make(chan string, 1)
	bridges := &BridgeConfig{Lines: []string{"1.2.3.4:443 FP"}}
	freshHealth := newTorHealth()
	var got StartConfig
	orig := startReady
	t.Cleanup(func() { startReady = orig })
	startReady = func(ctx context.Context, cfg StartConfig, _ time.Duration, _ func(int)) (*Node, error) {
		got = cfg
		return &Node{health: freshHealth}, nil
	}
	n := &Node{logCh: logCh, bridges: bridges, ctx: context.Background(), health: newTorHealth(), isolatedDialers: map[string]*tor.Dialer{"x": nil}}
	if err := n.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if got.logCh != logCh || got.Bridges != bridges {
		t.Fatal("the new process must use the node's log channel and bridges")
	}
	if n.isolatedDialers != nil || n.health != freshHealth {
		t.Fatal("dialers of the old process kept, or state of the new one not taken")
	}
}
