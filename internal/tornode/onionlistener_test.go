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

package tornode

import (
	"net"
	"testing"

	"github.com/cretz/bine/tor"
)

// An Accept running after the onion service dropped its LocalListener
// (what tor.OnionService.Close does) returns an error, never a nil
// dereference.
func TestOnionListenerAcceptAfterServiceClose(t *testing.T) {
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc := &tor.OnionService{LocalListener: local}
	l := &onionListener{svc: svc, local: local, addr: onionAddr("x.onion:80")}
	local.Close()
	svc.LocalListener = nil
	if _, err := l.Accept(); err == nil {
		t.Fatal("Accept on a closed service returned no error")
	}
	if l.Addr().String() != "x.onion:80" || l.Addr().Network() != "tcp" {
		t.Fatalf("unexpected addr %q", l.Addr())
	}
}
