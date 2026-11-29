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
	"fmt"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/config"
)

// TestAddLinesCapsTabs: a room keeps room_max_lines lines and the
// Console console_max_lines, the oldest dropped first; the own messages
// tracked for their acks follow the dropped lines.
func TestAddLinesCapsTabs(t *testing.T) {
	cfg := config.Default()
	cfg.RoomMaxLines, cfg.ConsoleMaxLines = 5, 3
	room := &roomTab{name: "room"}
	console := &roomTab{isConsole: true}
	m := &model{settingsFn: func() config.Config { return cfg }, tabs: []*roomTab{console, room}, active: 1}
	for i := range 8 {
		line := &chatLine{text: fmt.Sprint(i), msgID: uint64(i + 1)}
		m.appendRoomLines(room, 1, []*chatLine{line})
		m.addLines(console, chatLine{text: fmt.Sprint(i)})
	}
	if len(room.lines) != 5 || room.lines[0].text != "3" || room.lines[4].text != "7" {
		t.Fatalf("room lines %d, first %q: want the last 5", len(room.lines), room.lines[0].text)
	}
	if len(console.lines) != 3 || console.lines[0].text != "5" {
		t.Fatalf("console lines %d, first %q: want the last 3", len(console.lines), console.lines[0].text)
	}
	if len(room.ackLines) != 5 {
		t.Fatalf("own messages tracked: %d, want 5 (the lines still shown)", len(room.ackLines))
	}
	abs := room.ackLines[6]
	if got := room.lines[abs-room.droppedLines].text; got != "5" {
		t.Fatalf("msgID 6 resolves to line %q, want \"5\"", got)
	}
}

// TestQRShowBlockSizeFollowsTheTerminal: /cnt-show-qr puts more bytes in
// each frame on a larger terminal, never past qr_max_block_size.
func TestQRShowBlockSizeFollowsTheTerminal(t *testing.T) {
	cfg := config.Default()
	m := &model{settingsFn: func() config.Config { return cfg }, qrShowInfo: "▸ alice\n  addr:  x.onion"}
	m.lastTermW, m.lastTermH = 80, 24
	small := m.qrShowBlockSize()
	m.lastTermW, m.lastTermH = 240, 70
	large := m.qrShowBlockSize()
	if large <= small {
		t.Fatalf("block on 240x70 (%d) not larger than on 80x24 (%d)", large, small)
	}
	cfg.QRMaxBlockSize = 100
	if got := m.qrShowBlockSize(); got > 100 {
		t.Fatalf("block %d past qr_max_block_size 100", got)
	}
}

// TestSelfProbeRechecksIn: a confirmed "in" turns red when no knock
// arrives between a re-check and its deadline, and stays green when one
// does.
func TestSelfProbeRechecksIn(t *testing.T) {
	up := true
	m := model{torUp: &up}
	update := func(msg tea.Msg) {
		nm, _ := m.Update(msg)
		m = nm.(model)
	}
	in := true
	m.torIn = &in
	sent := time.Now()
	m.torInAt = sent.Add(-time.Minute)
	update(selfProbeCheckMsg{sent: sent})
	if m.torIn != nil && *m.torIn {
		t.Fatal(`"in" still green with no knock since the re-check`)
	}
	in2 := true
	m.torIn = &in2
	m.torInAt = sent.Add(time.Second)
	update(selfProbeCheckMsg{sent: sent})
	if m.torIn == nil || !*m.torIn {
		t.Fatal(`"in" turned red although a knock arrived`)
	}
}
