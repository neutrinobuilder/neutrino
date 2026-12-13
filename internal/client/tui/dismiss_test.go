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
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// dismissModel is a TUI whose dismiss check answers kind and that
// records the removals asked and the codes requested.
func dismissModel(kind int, removed *int, requested *int) *model {
	m := newModel(TUIParams{MyAddr: "a.onion"})
	m.dismissCheck = func([]byte) (int, time.Time) { return kind, time.Now().Add(-time.Hour) }
	m.requestRequesterCode = func([]byte) error { *requested++; return nil }
	m.requestRemoval = func(keymodel.KeyID, keymodel.RemovalKind, time.Time) error { *removed++; return nil }
	m.ownDevices = func() []keystore.OwnDevice { return nil }
	return &m
}

// TestDismissAsksCodeOfLiveDevice: "no longer in use or broken" about a
// device that answers now asks its code and removes nothing yet.
func TestDismissAsksCodeOfLiveDevice(t *testing.T) {
	removed, requested := 0, 0
	m := dismissModel(devicenet.DismissCode, &removed, &requested)
	cmd := m.cmdDismiss(keystore.OwnDevice{Sibling: []byte("c")})
	if cmd == nil {
		t.Fatal("no code requested")
	}
	msg, ok := cmd().(cosignRequestedMsg)
	if !ok || msg.err != nil || msg.after == nil {
		t.Fatalf("got %#v", msg)
	}
	if requested != 1 || removed != 0 {
		t.Fatalf("requested %d, removed %d", requested, removed)
	}
	// Once the code matched, the removal follows as without a code.
	m.cosignItem, m.cosignAfter = msg.item, msg.after
	m.cosignConfirm(msg.item, "")
	if removed != 1 {
		t.Fatalf("removed %d after the code", removed)
	}
}

// TestDismissAsksBrokenOfSilentDevice: a device heard from recently but
// silent now opens the question; "It is broken" removes it, "Type the
// code" asks its code.
func TestDismissAsksBrokenOfSilentDevice(t *testing.T) {
	for _, pick := range []int{0, 1} {
		removed, requested := 0, 0
		m := dismissModel(devicenet.DismissAsk, &removed, &requested)
		if cmd := m.cmdDismiss(keystore.OwnDevice{Sibling: []byte("c")}); cmd != nil {
			t.Fatal("acted before the answer")
		}
		if m.choice == nil || len(m.choice.options) != 3 {
			t.Fatalf("question: %+v", m.choice)
		}
		if cmd := m.choice.pick(m, pick); pick == 0 && cmd != nil {
			cmd()
		}
		if pick == 0 && (requested != 1 || removed != 0) {
			t.Fatalf("type the code: requested %d, removed %d", requested, removed)
		}
		if pick == 1 && (requested != 0 || removed != 1) {
			t.Fatalf("broken: requested %d, removed %d", requested, removed)
		}
	}
}

// TestDismissDirectOfLongSilentDevice: a device silent beyond
// sibling_detach_after is asked to be removed at once.
func TestDismissDirectOfLongSilentDevice(t *testing.T) {
	removed, requested := 0, 0
	m := dismissModel(devicenet.DismissDirect, &removed, &requested)
	m.cmdDismiss(keystore.OwnDevice{Sibling: []byte("c")})
	if requested != 0 || removed != 1 {
		t.Fatalf("requested %d, removed %d", requested, removed)
	}
}

// TestRemoteNukeAsksSince: /sec-remote-nuke asks the network password,
// then the time of the seizure; the order is issued only then, with that
// time, followed by the removal as seized from the same time.
func TestRemoteNukeAsksSince(t *testing.T) {
	m := newModel(TUIParams{MyAddr: "a.onion"})
	var nukedSince, removedSince time.Time
	var removedKind keymodel.RemovalKind
	m.remoteNuke = func(_ []byte, _ string, since time.Time) error { nukedSince = since; return nil }
	m.checkRemoteNuke = func([]byte, string) error { return nil }
	target := keystore.OwnDevice{ID: keymodel.KeyID{1}, Label: "C", Sibling: []byte("c")}
	m.ownDevices = func() []keystore.OwnDevice { return []keystore.OwnDevice{target} }
	m.requestRemoval = func(_ keymodel.KeyID, kind keymodel.RemovalKind, since time.Time) error {
		removedKind, removedSince = kind, since
		return nil
	}
	m.cmdRemoteNuke(SiblingInfo{DeviceID: []byte("c"), Label: "C"})
	if m.netPwdThen == nil {
		t.Fatal("no network password asked")
	}
	m.netPwdThen(&m, "net")
	if m.removeStep != removeSince || !nukedSince.IsZero() {
		t.Fatalf("step %v, nuked at %v before the time", m.removeStep, nukedSince)
	}
	m.removeSinceBuf = "2026-01-02 03:04"
	m.updateDeviceRemove(tea.KeyMsg{Type: tea.KeyEnter})
	want, _ := time.ParseInLocation(sinceLayout, "2026-01-02 03:04", time.Local)
	if !nukedSince.Equal(want) || !removedSince.Equal(want) || removedKind != keymodel.Seized {
		t.Fatalf("nuke %v, removal %v %v, want %v", nukedSince, removedKind, removedSince, want)
	}
}
