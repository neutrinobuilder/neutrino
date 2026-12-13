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
	"neutrino/internal/shared"
	"testing"
)

func noJoinTestModel() *model {
	return &model{
		tabs: []*roomTab{
			{isConsole: true},
			{name: "other", groupID: "g-other", invitedKeys: []shared.HexKey{"k"}, online: []shared.HexKey{"me"}},
			{name: "room", groupID: "g-room", invitedKeys: []shared.HexKey{"bob"}, online: []shared.HexKey{"me"}},
		},
		consoleIdx: 0,
		torTabIdx:  -1,
		pingTabIdx: -1,
	}
}

// A member joining while the popup is open closes it, so no later key
// can confirm closing a room with members in it.
func TestNoJoinPromptClosesWhenMemberJoins(t *testing.T) {
	m := noJoinTestModel()
	m.queueGroupNoJoinPrompt(2)
	if !m.groupNoJoinConfirmMode || m.groupNoJoinConfirmGroupID != "g-room" {
		t.Fatalf("popup not open for g-room: mode=%v gid=%q", m.groupNoJoinConfirmMode, m.groupNoJoinConfirmGroupID)
	}
	m.tabs[2].addOnline("bob")
	m.dropResolvedNoJoinPrompt()
	if m.groupNoJoinConfirmMode {
		t.Fatal("popup still open after a member joined")
	}
	if m.noJoinTabIdx("g-room") != -1 {
		t.Fatal("room with a member still reported as waiting")
	}
}

// Closing another tab shifts the indices: the popup must keep pointing
// at its own room, never at the tab that took its index.
func TestNoJoinPromptFollowsRoomAcrossTabClose(t *testing.T) {
	m := noJoinTestModel()
	m.queueGroupNoJoinPrompt(2)
	m.closeTabAt(1)
	idx := m.noJoinTabIdx(m.groupNoJoinConfirmGroupID)
	if idx != 1 || m.tabs[idx].name != "room" {
		t.Fatalf("popup resolves to index %d, want 1 (room)", idx)
	}
}

// A queued prompt whose room got a member before being shown is skipped.
func TestNoJoinPromptQueuedThenResolved(t *testing.T) {
	m := noJoinTestModel()
	m.queueGroupNoJoinPrompt(1)
	m.queueGroupNoJoinPrompt(2)
	if m.groupNoJoinConfirmGroupID != "g-other" || len(m.pendingNoJoinPrompts) != 1 {
		t.Fatalf("unexpected state: gid=%q queue=%v", m.groupNoJoinConfirmGroupID, m.pendingNoJoinPrompts)
	}
	m.tabs[2].addOnline("bob")
	m.tabs[1].addOnline("k")
	m.dropResolvedNoJoinPrompt()
	if m.groupNoJoinConfirmMode || len(m.pendingNoJoinPrompts) != 0 {
		t.Fatalf("resolved prompts still pending: mode=%v queue=%v", m.groupNoJoinConfirmMode, m.pendingNoJoinPrompts)
	}
}

// A member who joined and then left before the timeout: the room is not
// waiting for its first member, no prompt.
func TestNoJoinPromptNotAfterMemberLeft(t *testing.T) {
	m := noJoinTestModel()
	m.tabs[2].addOnline("bob")
	m.tabs[2].removeOnline("bob")
	m.queueGroupNoJoinPrompt(2)
	if m.groupNoJoinConfirmMode || len(m.pendingNoJoinPrompts) != 0 {
		t.Fatalf("prompt for a room a member already joined: mode=%v queue=%v", m.groupNoJoinConfirmMode, m.pendingNoJoinPrompts)
	}
	if m.noJoinTabIdx("g-room") != -1 {
		t.Fatal("room a member already joined reported as waiting")
	}
}
