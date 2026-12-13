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

package devicenet

import (
	"context"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestLeaveIdentityDeliversRevocation: a device deleting the identity
// revokes itself, LeaveIdentity hands the identity's state to the
// sibling hosting it at once, and the sibling holds the device revoked.
func TestLeaveIdentityDeliversRevocation(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	sameIdentity(t, a, b)
	b.dc.ApplyUpdates = func(ups []keystore.Update) {
		ApplyIdentityUpdates(context.Background(), b.u, b.path, config.Default(), ups, nil, time.Second, nil)
	}
	aDev, err := a.u.Identity.ModelDevice()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.u.Identity.RevokeSelf(); err != nil {
		t.Fatal(err)
	}
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a.dc.LeaveIdentity(ctx)
	if !a.dc.withdrawing.Load() {
		t.Fatal("the channel still works after LeaveIdentity")
	}
	bd, _ := b.u.Devices()
	if n := len(a.u.UpdatesFor(bd.DeviceID)); n != 0 {
		t.Fatalf("%d updates still owed to the sibling", n)
	}
	b.dc.tryUpdates()
	if st := b.u.Identity.ModelGraph.States(time.Now().Unix())[aDev.ID()]; st != keymodel.Revoked {
		t.Fatalf("the sibling holds the leaving device as %v, want revoked", st)
	}
}
