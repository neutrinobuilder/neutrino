package screens

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/keymodel"
)

// TestRefusedMemberDeviceIsNotRecognized checks that a member whose device
// this identity does not trust (DeviceAuth.VerifyMember refuses it, as for
// a device whose content key the contact revoked) is never recognized, so
// never a file recipient, and its messages stay pending. Desktop
// counterpart: TestRefusedMemberDeviceIsNotRecognized (internal/client/tui).
func TestRefusedMemberDeviceIsNotRecognized(t *testing.T) {
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cli := client.New("127.0.0.1", 0, "me", "g1", false, client.DeviceAuth{
		VerifyMember: func([]byte, keymodel.Member) bool { return false },
	})
	cli.RegisterUser("uid-bob", "bob", bobPub)
	seed := make([]byte, 32)
	seed[0] = 1
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: bobPub}}.Encode()
	if cli.RegisterMember("uid-bob", encoded) {
		t.Fatal("refused device kept")
	}
	room := &chat.RoomState{Cli: cli}
	if room.MemberDeviceKnown(client.MemberKeyOf(bobPub)) {
		t.Fatal("refused device recognized")
	}
	sig := keymodel.EncodeSig(dev.Sign(keymodel.RoomMsgMsg("g1", "k", 0, 0, 0, "c")))
	if got := cli.VerifyMsg("uid-bob", "k", 0, 0, 0, "c", sig); got != client.SigPending {
		t.Fatalf("message from a refused device: %v, want pending", got)
	}
}
