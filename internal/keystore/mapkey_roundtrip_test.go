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

package keystore

import (
	"time"

	"encoding/json"
	"neutrino/internal/keymodel"
	"testing"
)

// TestSyncPayloadCarriesContactGraph: the contacts sent to a sibling
// carry the contact's root and device graph through the JSON of the sync
// payload, so the sibling can reach the contact and accept its knocks.
func TestSyncPayloadCarriesContactGraph(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	befriend(t, alice, bob)
	data, err := json.Marshal(alice.SiblingContactsSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var got []Contact
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ModelRoot == nil || got[0].ModelGraph == nil {
		t.Fatalf("contact sent without its graph: %+v", got)
	}
	bobDev, _ := bob.ModelDevice()
	if st, ok := got[0].ModelGraph.State(bobDev.ID(), time.Now().Unix()); !ok || st != keymodel.Valid {
		t.Fatalf("bob's device in the graph sent: %v", st)
	}
}
