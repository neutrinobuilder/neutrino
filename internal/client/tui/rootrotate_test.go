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
	"bytes"
	"testing"

	"neutrino/internal/shared"
)

// TestApplyRootRotateAckUpdatesPending verifies that an incoming
// root_rotate_ack removes the sender from the pending lists and attempts
// finalization (no time-based expiry).
func TestApplyRootRotateAckUpdatesPending(t *testing.T) {
	var ackedPub []byte
	var finalizeCalled bool
	m := &model{
		ackRootRotationContact: func(pub []byte) bool {
			ackedPub = pub
			return true
		},
		maybeFinalizeRootRotation: func() {
			finalizeCalled = true
		},
	}
	cmd := m.applyRootRotateAck(shared.KnockPayload{Type: "root_rotate_ack", FromUsername: "bob", FromIdentityPub: testPub("bob")})
	if cmd == nil {
		t.Fatal("want a non-nil tea.Cmd")
	}
	cmd()
	if !bytes.Equal(ackedPub, testPub("bob")) {
		t.Errorf("ackRootRotationContact called with %x, want bob's key", ackedPub)
	}
	if !finalizeCalled {
		t.Error("maybeFinalizeRootRotation must be called after every ack")
	}
}
