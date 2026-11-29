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
	"neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// ReportDanger reports member pub in danger to the other members, once
// while the room's composition stays the same; host: it hosts the room.
// send delivers the report to one member's device, directly, never
// through the room's host, which may be the device in danger; it is
// called here, so the room may close right after.
func (r *RoomState) ReportDanger(pub []byte, host bool, send func(toPub []byte, dev keymodel.DevicePub, n shared.DangerNotice)) {
	if r.Cli == nil || send == nil {
		return
	}
	key := client.MemberKeyOf(pub)
	r.dangerMu.Lock()
	if r.dangerSent[key] {
		r.dangerMu.Unlock()
		return
	}
	if r.dangerSent == nil {
		r.dangerSent = map[shared.HexKey]bool{}
	}
	r.dangerSent[key] = true
	r.dangerMu.Unlock()
	n := shared.DangerNotice{IdentityPub: append([]byte(nil), pub...), Host: host}
	for _, mb := range r.MembersSnapshot() {
		to := client.MemberKeyOf(mb.IdentityPub)
		if to == key || to == r.MyKey {
			continue
		}
		uid := r.Cli.LookupUserID(to)
		if uid == "" {
			continue
		}
		dev, ok := r.Cli.MemberDevice(uid)
		if !ok {
			continue
		}
		send(append([]byte(nil), mb.IdentityPub...), dev, n)
	}
}

// SetOnDangerNotice sets the callback run when another member reports a
// member in danger (see RoomState.onDangerNotice).
func (r *RoomState) SetOnDangerNotice(cb func(pub []byte, host bool) bool) {
	r.dangerMu.Lock()
	r.onDangerNotice = cb
	r.dangerMu.Unlock()
}

// DangerReported reports whether another member reported member key in
// danger here.
func (r *RoomState) DangerReported(key shared.HexKey) bool {
	r.dangerMu.Lock()
	defer r.dangerMu.Unlock()
	return r.dangerReported[key]
}

// ApplyDangerNotice handles a member reported in danger by member from
// (a member_danger knock): heard only from a member of this room about
// another of its members, kept, and passed to OnDangerNotice, the first
// time.
func (r *RoomState) ApplyDangerNotice(from []byte, n shared.DangerNotice) {
	if len(n.IdentityPub) != 32 {
		return
	}
	key := client.MemberKeyOf(n.IdentityPub)
	isMember := func(k shared.HexKey) bool {
		for _, mb := range r.MembersSnapshot() {
			if client.MemberKeyOf(mb.IdentityPub) == k {
				return true
			}
		}
		return false
	}
	if !isMember(client.MemberKeyOf(from)) || !isMember(key) {
		return
	}
	r.dangerMu.Lock()
	if r.dangerReported[key] {
		r.dangerMu.Unlock()
		return
	}
	cb := r.onDangerNotice
	r.dangerMu.Unlock()
	if cb == nil || !cb(n.IdentityPub, n.Host) {
		return
	}
	r.dangerMu.Lock()
	if r.dangerReported == nil {
		r.dangerReported = map[shared.HexKey]bool{}
	}
	r.dangerReported[key] = true
	r.dangerMu.Unlock()
	r.notify(Event{UsersChanged: true})
}
