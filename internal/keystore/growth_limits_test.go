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

import "testing"

// TestDeleteContactDropsRootTags: deleting a contact forgets the root's
// knock tags toward its devices and keeps the others.
func TestDeleteContactDropsRootTags(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	befriend(t, alice, bob)
	bobDev, _ := bob.ModelDevice()
	gone := "root:" + bobDev.ID().String()
	alice.ModelRootTags = map[string][]byte{gone: {1}, "root:other": {2}}
	if !alice.DeleteContactByPub(bob.IdentityPubKey()) {
		t.Fatal("contact not deleted")
	}
	if _, ok := alice.ModelRootTags[gone]; ok {
		t.Fatal("tag toward the deleted contact's device kept")
	}
	if _, ok := alice.ModelRootTags["root:other"]; !ok {
		t.Fatal("unrelated tag dropped")
	}
}

// TestDetachDropsCodeConfirmed: a detached sibling leaves the list of the
// siblings confirmed with their code.
func TestDetachDropsCodeConfirmed(t *testing.T) {
	gone, kept := []byte{1, 2, 3}, []byte{4, 5, 6}
	d := DeviceSection{
		DeviceID:      []byte{9},
		Siblings:      []SiblingEntry{{DeviceID: gone}, {DeviceID: kept}},
		CodeConfirmed: [][]byte{gone, kept},
	}
	d.applyDetach(gone, nil)
	if hasID(d.CodeConfirmed, gone) {
		t.Fatal("detached sibling still code-confirmed")
	}
	if !hasID(d.CodeConfirmed, kept) {
		t.Fatal("other sibling dropped")
	}
}
