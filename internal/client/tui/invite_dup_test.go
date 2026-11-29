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

	"neutrino/internal/shared"
)

// An invite resent by the host while our tab of that room is still
// connecting is neither queued nor shown.
func TestInviteForOpenRoomIgnored(t *testing.T) {
	m := wakeTestModel(time.Now())
	m.tabs[1].awaitingJoin = true
	nm, _ := m.Update(knockMsg(shared.KnockPayload{GroupID: "g-room", FromUsername: "bob"}))
	got := nm.(model)
	if len(got.pendingKnocks) != 0 || got.inviteModalMode {
		t.Fatalf("invite for an open room queued: pendingKnocks=%d modal=%v", len(got.pendingKnocks), got.inviteModalMode)
	}
}

// Once the tab's connection has failed for good, a new invite to the
// same room is shown again.
func TestInviteForFailedRoomShown(t *testing.T) {
	m := wakeTestModel(time.Now())
	nm, _ := m.Update(knockMsg(shared.KnockPayload{GroupID: "g-room", FromUsername: "bob"}))
	got := nm.(model)
	if len(got.pendingKnocks) != 1 || !got.inviteModalMode {
		t.Fatalf("invite for a failed room not shown: pendingKnocks=%d modal=%v", len(got.pendingKnocks), got.inviteModalMode)
	}
}

// A resent invite queued while the host is not ready replaces the
// queued one.
func TestPendingJoinReplacedByResentInvite(t *testing.T) {
	m := wakeTestModel(time.Now())
	for range 2 {
		m.queuePendingJoin(pendingKnock{KnockPayload: shared.KnockPayload{GroupID: "g-other", FromUsername: "bob"}})
	}
	if len(m.pendingJoins) != 1 {
		t.Fatalf("pendingJoins = %d, want 1", len(m.pendingJoins))
	}
}
