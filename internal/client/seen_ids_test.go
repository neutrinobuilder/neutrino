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

package client

import (
	"crypto/mlkem"
	"testing"

	"neutrino/internal/shared"
)

// TestSeenIDsLastForTheRoom: a msgID arrived again is a duplicate however
// long after its first arrival, as a member offline for a long time
// makes its sender re-encrypt it well past twice the TTL.
func TestSeenIDsLastForTheRoom(t *testing.T) {
	var s SeenIDs
	if s.Has(1) || s.Seen(1) {
		t.Fatal("first arrival reported as a duplicate")
	}
	for i := uint64(2); i < 1002; i++ {
		s.Seen(i)
	}
	if !s.Has(1) || !s.Seen(1) {
		t.Fatal("re-sent copy not reported as a duplicate")
	}
	if n := s.Len(); n != 1001 {
		t.Fatalf("%d msgIDs remembered, want 1001", n)
	}
}

// TestRetiredKeyIDs: a newer sender_key of the same member retires the
// previous keyID, reported once by TakeRetiredKeyIDs.
func TestRetiredKeyIDs(t *testing.T) {
	receiver := New("127.0.0.1", 0, "b", "", false, DeviceAuth{})
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	receiver.mlkemDecap = dk
	var ids []string
	for i := 0; i < 2; i++ {
		key := make([]byte, 32)
		key[0] = byte(i + 1)
		payload, err := shared.HybridECIESEncrypt(receiver.sessionPriv.PublicKey(), dk.EncapsulationKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := receiver.StorePeerSenderKey("uid-a", payload); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, shared.DeriveKeyID(key))
	}
	got := receiver.TakeRetiredKeyIDs()
	if len(got) != 1 || got[0] != ids[0] {
		t.Fatalf("retired %v, want [%s]", got, ids[0])
	}
	if again := receiver.TakeRetiredKeyIDs(); len(again) != 0 {
		t.Fatalf("retired reported twice: %v", again)
	}
}
