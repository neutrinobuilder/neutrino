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

// TestGraphNewsKnockIsNoInvite: a graph_news knock, whose news the
// keystore applied when opening it, adds no pending invite and opens
// no invite popup.
func TestGraphNewsKnockIsNoInvite(t *testing.T) {
	m := wakeTestModel(time.Now())
	out, _ := m.Update(knockMsg(shared.KnockPayload{Type: "graph_news", FromUsername: "bob", FromIdentityPub: make([]byte, 32)}))
	got := out.(model)
	if len(got.pendingKnocks) != 0 || got.inviteModalMode {
		t.Fatalf("graph_news taken as an invite: pendingKnocks=%d modal=%v", len(got.pendingKnocks), got.inviteModalMode)
	}
}
