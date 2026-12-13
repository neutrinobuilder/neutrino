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
	"encoding/hex"
	"testing"

	"neutrino/internal/shared"
)

// TestContactDeviceCounts: a contact's device that revoked itself counts
// as revoked in this identity's graph of the contact, over the devices
// known, and no longer as ready; the root's fingerprint stays.
func TestContactDeviceCounts(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	befriend(t, alice, bob)
	bobRoot, err := bob.OpenRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	rootID := bobRoot.Public().ID()
	rootHex := hex.EncodeToString(rootID[:])
	c := alice.ContactDeviceCounts(bob.IdentityPubKey())
	if c.Revoked != 0 || c.Total != 1 || c.Ready != 1 {
		t.Fatalf("before: %d of %d revoked, %d ready", c.Revoked, c.Total, c.Ready)
	}
	if c.Root != rootHex[len(rootHex)-8:] {
		t.Fatalf("root fingerprint %q, want the last 8 hex digits of %s", c.Root, rootHex)
	}
	if err := bob.RevokeSelf(); err != nil {
		t.Fatal(err)
	}
	news, err := bob.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "graph_news"})
	if err != nil {
		t.Fatal(err)
	}
	alice.OpenKnock([]byte(news))
	if c := alice.ContactDeviceCounts(bob.IdentityPubKey()); c.Revoked != 1 || c.Total != 1 || c.Ready != 0 || c.Root != rootHex[len(rootHex)-8:] {
		t.Fatalf("after: %d of %d revoked, %d ready, root %q", c.Revoked, c.Total, c.Ready, c.Root)
	}
}
