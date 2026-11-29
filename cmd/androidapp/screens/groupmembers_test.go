package screens

import (
	"net"
	"testing"
	"time"

	"neutrino/internal/keystore"
	"neutrino/internal/server"
	"neutrino/internal/shared"
)

func TestInviteAddrsForNeedsAValidDevice(t *testing.T) {
	st := newTestState(t, "alice")
	if _, ok := inviteAddrsFor(st, testPub("bob")); ok {
		t.Error("an unknown contact must never yield an address")
	}
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: testPub("bob")})
	if _, ok := inviteAddrsFor(st, testPub("bob")); ok {
		t.Error("a contact with no device graph must not yield an address")
	}
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	card, err := bob.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.KS.AddContact(c)
	if addrs, ok := inviteAddrsFor(st, bob.IdentityPubKey()); !ok || len(addrs) != 1 {
		t.Fatalf("a contact with one valid device must yield one address, got %v", addrs)
	}
}

func TestMemberDisplayNamePrefersLocalName(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	room.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
	if got := memberDisplayName(st, room, testKey("bob")); got != "bob" {
		t.Errorf("member not in the address book: got %q, want the name known in the room \"bob\"", got)
	}
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: testPub("bob"), LocalName: "Bobby"})
	if got := memberDisplayName(st, room, testKey("bob")); got != "Bobby" {
		t.Errorf("saved contact: got %q, want the local name \"Bobby\"", got)
	}
}

// TestRevokeContactRoomAccess: deleting a contact ("Delete" button of
// buildContactDetail) silently removes it from every open room we host
// where it is a member, before the contact itself is removed from the
// address book.
func TestRevokeContactRoomAccess(t *testing.T) {
	t.Run("removes the contact from every host room where it is a member", func(t *testing.T) {
		st := newTestState(t, "alice")
		st.Registry = server.NewRoomRegistry()
		room := newTestRoomState(t, "alice")
		room.GroupID = "g1"
		room.HostKey = room.MyKey
		room.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
		st.Registry.AddMember("g1", testPub("bob"), "bob")
		st.RegisterRoom(room)

		revokeContactRoomAccess(st, testPub("bob"))

		if _, ok := st.Registry.Member("g1", testPub("bob")); ok {
			t.Error("expected bob removed from the room on the host's server")
		}
		if !room.MemberLeft(testKey("bob")) {
			t.Error("expected bob to be marked banned (MemberLeft) after revocation")
		}
	})

	t.Run("no-op for a room where the contact is not a member", func(t *testing.T) {
		st := newTestState(t, "alice")
		st.Registry = server.NewRoomRegistry()
		room := newTestRoomState(t, "alice")
		room.GroupID = "g1"
		room.HostKey = room.MyKey
		st.RegisterRoom(room)

		revokeContactRoomAccess(st, testPub("bob")) // must not panic nor ban anyone

		if room.MemberLeft(testKey("bob")) {
			t.Error("a contact that was never a member must not be banned")
		}
	})
}

func TestIsRoomHost(t *testing.T) {
	local := newTestRoomState(t, "alice")
	if !isRoomHost(local) {
		t.Error("a client without a remote dialer must be the host")
	}

	remote := newTestRoomState(t, "alice")
	var d net.Dialer
	remote.Cli.SetDialer(d.DialContext)
	if isRoomHost(remote) {
		t.Error("a client with a remote dialer (Tor/I2P) must never be the host")
	}
}
