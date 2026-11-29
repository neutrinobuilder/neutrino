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
)

// TestAdoptSyncedContacts verifies what a sync between our own devices
// brings into memory: a contact not shown yet is added, an existing one
// keeps its in-memory state.
func TestAdoptSyncedContacts(t *testing.T) {
	bobPub := bytes.Repeat([]byte{1}, 32)
	carolPub := bytes.Repeat([]byte{2}, 32)
	m := &model{
		contacts: []ContactInfo{{Username: "bob", LocalName: "in-memory", IdentityPub: bobPub}},
		contactsSnapshot: func() []ContactInfo {
			return []ContactInfo{
				{Username: "bob", LocalName: "from-keystore", IdentityPub: bobPub},
				{Username: "carol", IdentityPub: carolPub},
			}
		},
	}

	m.adoptSyncedContacts()

	if len(m.contacts) != 2 || m.contacts[1].Username != "carol" {
		t.Fatalf("contacts = %+v, want bob and carol", m.contacts)
	}
	if m.contacts[0].LocalName != "in-memory" {
		t.Error("a contact already in memory was overwritten")
	}

	// A second run with nothing new changes nothing.
	m.adoptSyncedContacts()
	if len(m.contacts) != 2 {
		t.Errorf("second adoption changed the address book: %+v", m.contacts)
	}
}
