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

package screens

import (
	"context"
	"testing"

	"neutrino/androidapp/appstate"
	"neutrino/internal/transport"
)

// closedTransport is a transport.Transport that records Close.
type closedTransport struct {
	transport.Transport
	closed bool
}

func (c *closedTransport) Close() error { c.closed = true; return nil }

// TestCloseSessionClearsTransport: closing the session closes the
// network and clears st.Transport, so a rescue pod still running starts
// a network of its own instead of dialing a closed one.
func TestCloseSessionClearsTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tr := &closedTransport{}
	st := &appstate.State{Ctx: ctx, Cancel: cancel, Transport: tr, MyAddr: "x.b32.i2p"}
	closeSession(st)
	if !tr.closed {
		t.Fatal("network not closed")
	}
	if st.Transport != nil {
		t.Fatal("st.Transport still set after closeSession")
	}
	if st.MyAddr != "" {
		t.Fatalf("MyAddr %q after closeSession", st.MyAddr)
	}
}
