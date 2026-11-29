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
	"testing"

	"neutrino/internal/client"
)

// TestMyIdentityURICarriesTheCard: the nu:// URI shown by
// cmdInfo("self")/cmdShowQR is the username and this identity's card.
func TestMyIdentityURICarriesTheCard(t *testing.T) {
	m := model{
		myUsername: "alice",
		identityCard: func(pub []byte) string {
			if pub != nil {
				t.Fatal("own card asked with a key")
			}
			return "CARD"
		},
	}
	if got := m.myIdentityURI(); got != client.IdentityURI("alice", "CARD") {
		t.Fatalf("got %q", got)
	}
}
