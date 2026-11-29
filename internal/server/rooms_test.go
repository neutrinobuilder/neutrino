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

package server_test

import (
	"bytes"
	"testing"

	serverhs "neutrino/internal/server"
	"neutrino/internal/shared"
)

// TestRoomRegistryMembers covers AddMember/Member/RemoveMember: a member
// is found by its identity with the label it was invited with, a second
// AddMember updates the label, and a removed member is no longer found.
func TestRoomRegistryMembers(t *testing.T) {
	reg := serverhs.NewRoomRegistry()
	alice := bytes.Repeat([]byte{1}, 32)
	bob := bytes.Repeat([]byte{2}, 32)
	reg.AddMember("room-1", alice, "alice")
	reg.AddMember("room-1", bob, "bob")
	if label, ok := reg.Member("room-1", alice); !ok || label != "alice" {
		t.Fatalf("Member(alice) = %q, %v", label, ok)
	}
	if _, ok := reg.Member("room-2", alice); ok {
		t.Fatal("Member: alice found in a room she was never invited to")
	}
	reg.AddMember("room-1", alice, "alice2")
	if label, _ := reg.Member("room-1", alice); label != "alice2" {
		t.Errorf("label after a second AddMember = %q, want alice2", label)
	}
	if n := len(reg.MemberIdentities("room-1")); n != 2 {
		t.Errorf("MemberIdentities: %d members, want 2", n)
	}
	reg.RemoveMember("room-1", bob)
	if _, ok := reg.Member("room-1", bob); ok {
		t.Fatal("RemoveMember: bob still a member")
	}
	if _, ok := reg.Member("room-1", alice); !ok {
		t.Fatal("RemoveMember: alice removed with bob")
	}
}

func TestRoomRegistryGetOrCreateRoomIdempotent(t *testing.T) {
	reg := serverhs.NewRoomRegistry()
	s1 := reg.GetOrCreateRoom("room-1")
	s2 := reg.GetOrCreateRoom("room-1")
	if s1 != s2 {
		t.Fatal("GetOrCreateRoom: repeated calls on the same roomID return different states")
	}
}

func TestRoomRegistryGetOrCreateRoomIsolation(t *testing.T) {
	reg := serverhs.NewRoomRegistry()
	s1 := reg.GetOrCreateRoom("room-1")
	s2 := reg.GetOrCreateRoom("room-2")
	if s1 == s2 {
		t.Fatal("GetOrCreateRoom: different rooms share the same state")
	}
}

func TestRoomRegistryTotalSessions(t *testing.T) {
	reg := serverhs.NewRoomRegistry()
	if reg.TotalSessions() != 0 {
		t.Fatal("TotalSessions: want 0 on an empty registry")
	}
	// GetOrCreateRoom by itself doesn't add sessions.
	reg.GetOrCreateRoom("room-1")
	if reg.TotalSessions() != 0 {
		t.Fatal("TotalSessions: want 0 without added sessions")
	}
}

// TestRoomRegistryConcurrentAccess doesn't assert application behavior: it
// exists to surface data races under `go test -race` (RoomRegistry uses a
// sync.RWMutex shared across AddMember/GetOrCreateRoom/Member/TotalSessions).
func TestRoomRegistryConcurrentAccess(t *testing.T) {
	reg := serverhs.NewRoomRegistry()
	done := make(chan struct{})
	for i := range 20 {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			id, _ := shared.RandomBytes(32)
			const roomID = "room-x"
			reg.AddMember(roomID, id, "user")
			reg.GetOrCreateRoom(roomID)
			reg.Member(roomID, id)
			reg.TotalSessions()
		}(i)
	}
	for range 20 {
		<-done
	}
}
