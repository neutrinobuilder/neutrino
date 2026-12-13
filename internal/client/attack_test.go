package client

import (
	"crypto/mlkem"
	"testing"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// hostAttackRoom returns a receiving client in room1 that knows member
// "me" with device dev, as the host showed it, and the encoded member.
func hostAttackRoom(t *testing.T, dev *keymodel.DeviceKey) *Client {
	t.Helper()
	seed := make([]byte, 32)
	seed[0] = 4
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	identity := root.Public().Sign.Ed
	m := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: identity}}
	encoded, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	rx := New("127.0.0.1", 0, "rx", "room1", false, DeviceAuth{
		VerifyMember: func([]byte, keymodel.Member) bool { return true },
	})
	rx.RegisterUser("uid-me", "me", identity)
	if !rx.RegisterMember("uid-me", encoded) {
		t.Fatal("member refused")
	}
	return rx
}

// TestAttackHostForgesMemberMessage: the host signs, with its own
// device, a message and a file announcement in a member's name: both
// are refused, the member's device did not sign them.
func TestAttackHostForgesMemberMessage(t *testing.T) {
	dev, _ := keymodel.GenerateDeviceKey()
	host, _ := keymodel.GenerateDeviceKey()
	rx := hostAttackRoom(t, dev)
	sig := keymodel.EncodeSig(host.Sign(keymodel.RoomMsgMsg("room1", "k1", 0, 1, 7, "ct")))
	if got := rx.VerifyMsg("uid-me", "k1", 0, 1, 7, "ct", sig); got != SigInvalid {
		t.Fatalf("message signed by the host: %v, want invalid", got)
	}
	hash := []byte("hash")
	fsig := keymodel.EncodeSig(host.Sign(keymodel.FileAnnounceMsg("room1", "t1", hash, "ts")))
	if got := rx.VerifyFileAnnounce("uid-me", "t1", hash, "ts", fsig); got != SigInvalid {
		t.Fatalf("file announcement signed by the host: %v, want invalid", got)
	}
	good := keymodel.EncodeSig(dev.Sign(keymodel.RoomMsgMsg("room1", "k1", 0, 1, 7, "ct")))
	if got := rx.VerifyMsg("uid-me", "k1", 0, 1, 7, "ct", good); got != SigValid {
		t.Fatalf("message signed by the member's device: %v", got)
	}
}

// TestAttackHostReplaysMessage: the host delivers a member's genuine
// signature under another position, message ID or ciphertext: refused.
func TestAttackHostReplaysMessage(t *testing.T) {
	dev, _ := keymodel.GenerateDeviceKey()
	rx := hostAttackRoom(t, dev)
	sig := keymodel.EncodeSig(dev.Sign(keymodel.RoomMsgMsg("room1", "k1", 3, 4, 9, "ct")))
	for name, got := range map[string]SigStatus{
		"another position":   rx.VerifyMsg("uid-me", "k1", 4, 4, 9, "ct", sig),
		"another message ID": rx.VerifyMsg("uid-me", "k1", 3, 4, 10, "ct", sig),
		"another ciphertext": rx.VerifyMsg("uid-me", "k1", 3, 4, 9, "ct2", sig),
		"another key":        rx.VerifyMsg("uid-me", "k2", 3, 4, 9, "ct", sig),
	} {
		if got != SigInvalid {
			t.Fatalf("signature moved to %s: %v, want invalid", name, got)
		}
	}
}

// TestAttackHostSubstitutesPromoteCard: the host delivers, as a member's
// /grp-promote, an identity card of its choice signed by its own device:
// refused.
func TestAttackHostSubstitutesPromoteCard(t *testing.T) {
	dev, _ := keymodel.GenerateDeviceKey()
	host, _ := keymodel.GenerateDeviceKey()
	rx := hostAttackRoom(t, dev)
	decap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	rx.mlkemDecap = decap
	ts := shared.NowTS()
	card := "host-chosen-card"
	payload, err := shared.EncryptRelPromote(rx.sessionPriv.PublicKey(), decap.EncapsulationKey(), shared.RelPromotePayload{
		Card: card, Ts: ts, Sig: keymodel.EncodeSig(host.Sign(keymodel.PromoteMsg("room1", card, ts))),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := rx.OpenRelPromote("uid-me", payload); ok {
		t.Fatal("a card signed by the host accepted as the member's")
	}
}
