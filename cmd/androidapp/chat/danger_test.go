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

package chat

import (
	"bytes"
	"testing"

	"neutrino/internal/client"
	"neutrino/internal/shared"
)

// TestDangerNoticeApplied: a member reported in danger by another
// member of the room is passed to the screen once and kept only when the
// screen says it applies here; a report from outside the room, or about
// someone outside it, is dropped.
func TestDangerNoticeApplied(t *testing.T) {
	pub := bytes.Repeat([]byte{7}, 32)
	from := bytes.Repeat([]byte{8}, 32)
	r := &RoomState{Members: []shared.MemberInfo{{Username: "x", IdentityPub: pub}, {Username: "y", IdentityPub: from}}}
	calls := 0
	applies := false
	r.SetOnDangerNotice(func(p []byte, host bool) bool {
		calls++
		if !bytes.Equal(p, pub) || !host {
			t.Fatalf("callback with %x host=%v", p, host)
		}
		return applies
	})
	n := shared.DangerNotice{IdentityPub: pub, Host: true}
	r.ApplyDangerNotice(bytes.Repeat([]byte{9}, 32), n)
	r.ApplyDangerNotice(from, shared.DangerNotice{IdentityPub: bytes.Repeat([]byte{9}, 32)})
	if calls != 0 {
		t.Fatal("a report from or about someone outside the room was heard")
	}
	r.ApplyDangerNotice(from, n)
	if r.DangerReported(client.MemberKeyOf(pub)) {
		t.Fatal("kept though it does not apply")
	}
	applies = true
	r.ApplyDangerNotice(from, n)
	r.ApplyDangerNotice(from, n)
	if !r.DangerReported(client.MemberKeyOf(pub)) || calls != 2 {
		t.Fatalf("reported=%v calls=%d", r.DangerReported(client.MemberKeyOf(pub)), calls)
	}
}
