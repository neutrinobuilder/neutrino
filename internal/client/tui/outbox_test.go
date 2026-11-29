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
	"testing"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/shared"
)

// Messages typed while the room has no connection wait in the outbox
// and leave in order once it is back.
func TestOutboxQueuesWhileDisconnectedThenFlushesInOrder(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", false, client.DeviceAuth{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tab := &roomTab{name: "room", groupID: "g-room", cli: cli, ctx: ctx, cancel: cancel}
	m := &model{tabs: []*roomTab{{isConsole: true}, tab}, consoleIdx: 0, active: 1, torTabIdx: -1, pingTabIdx: -1}

	for _, text := range []string{"one", "two"} {
		if cmd := m.sendMessage(text); cmd == nil {
			t.Fatalf("send %q while disconnected: no notice", text)
		}
	}
	if len(tab.outbox) != 2 || tab.outbox[0].text != "one" || tab.outbox[1].text != "two" {
		t.Fatalf("outbox = %+v, want [one two]", tab.outbox)
	}

	conn, frames := newCapturingTestWSConnTUI(t)
	cli.Conn = conn
	nm, _ := m.Update(m.flushOutbox(1)())
	m = ptr(nm.(model))
	if f := m.tabs[1]; len(f.outbox) != 0 || f.outboxFlushing {
		t.Fatalf("outbox after flush = %d, flushing %v", len(f.outbox), f.outboxFlushing)
	}
	for want := 0.0; want < 2; want++ {
		select {
		case f := <-frames:
			if f["mseq"] != want {
				t.Fatalf("frame mseq = %v, want %v", f["mseq"], want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("frame %v not sent", want)
		}
	}
}

// /grp-reconnect shows nobody online until the new connection's init.
func TestGrpReconnectClearsOnline(t *testing.T) {
	m := wakeTestModel(time.Now())
	m.active = 1
	m.tabs[1].online = []shared.HexKey{"a", "b"}
	m.cmdReconnect()
	if len(m.tabs[1].online) != 0 {
		t.Fatalf("online after /grp-reconnect = %v", m.tabs[1].online)
	}
}

func ptr(m model) *model { return &m }
