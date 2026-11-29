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
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// TestRefusedMemberDeviceIsNotRecognized: a member whose device this
// identity does not trust (DeviceAuth.VerifyMember refuses it, as for a
// device whose content key the contact revoked) is never a file
// recipient, and its messages stay pending, never valid.
func TestRefusedMemberDeviceIsNotRecognized(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "g1", false, client.DeviceAuth{
		VerifyMember: func([]byte, keymodel.Member) bool { return false },
	})
	cli.RegisterUser("uid-bob", "bob", testPub("bob"))
	seed := make([]byte, 32)
	copy(seed, "bob")
	root, _ := keymodel.RootFromSeed(seed)
	dev, _ := keymodel.GenerateDeviceKey()
	encoded, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()
	if cli.RegisterMember("uid-bob", encoded) {
		t.Fatal("refused device kept")
	}
	bob := client.MemberKeyOf(testPub("bob"))
	tab := &roomTab{groupID: "g1", cli: cli, online: []shared.HexKey{bob}}
	m := &model{tabs: []*roomTab{tab}, myIdentityPub: testPub("me")}
	if m.memberDeviceKnown(tab, bob) {
		t.Fatal("refused device recognized")
	}
	if got := m.eligibleFileRecipients(0); len(got) != 0 {
		t.Fatalf("refused device among the file recipients: %v", got)
	}
	enc := "ciphertext"
	sig := keymodel.EncodeSig(dev.Sign(keymodel.RoomMsgMsg("g1", "k", 0, 0, 0, enc)))
	if got := cli.VerifyMsg("uid-bob", "k", 0, 0, 0, enc, sig); got != client.SigPending {
		t.Fatalf("message from a refused device: %v, want pending", got)
	}
}
