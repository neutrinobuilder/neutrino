package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

func TestDispatchUnknownAndEmptyTypeAreRoomInvites(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if !Dispatch(t.Context(), st, shared.KnockPayload{Type: "", GroupID: "room-1"}) {
		t.Error("empty Type with GroupID must return true (room knock/invite)")
	}
	if !Dispatch(t.Context(), st, shared.KnockPayload{Type: "something_unknown", GroupID: "room-1"}) {
		t.Error("an unknown type with GroupID must return true, as permissive as the desktop")
	}
}

func TestDispatchLegacyKnockWithoutGroupIDIsNotInvite(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if Dispatch(t.Context(), st, shared.KnockPayload{Type: "", GroupID: ""}) {
		t.Error("empty Type WITHOUT GroupID must never be shown as an invite (as on desktop)")
	}
	if Dispatch(t.Context(), st, shared.KnockPayload{Type: "something_unknown", GroupID: ""}) {
		t.Error("an unknown type WITHOUT GroupID must not be shown as an invite")
	}
}

func TestDispatchSelfProbeSetsTorIn(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if st.TorIn() {
		t.Fatal("precondition: TorIn must start false")
	}
	if isInvite := Dispatch(t.Context(), st, shared.KnockPayload{Type: "self_probe"}); isInvite {
		t.Error("self_probe is not a room invite")
	}
	if !st.TorIn() {
		t.Error("TorIn must be true after a self_probe")
	}
}

func TestDispatchProbeAckUpdatesContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})

	Dispatch(t.Context(), st, shared.KnockPayload{
		Type:            "probe_ack",
		FromUsername:    "bob",
		FromIdentityPub: bobPub,
	})

	c, ok := contactNamed(st, "bob")
	if !ok || c.LastAckAt.IsZero() {
		t.Error("LastAckAt should have been set by the probe_ack")
	}
	if _, _, seen, _ := st.ContactStatus(bobPub); seen == nil || !*seen {
		t.Error("seenByPeer should be true after a probe_ack")
	}
}

func TestDispatchProbeAckIgnoresMismatchedKey(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})

	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	Dispatch(t.Context(), st, shared.KnockPayload{
		Type:            "probe_ack",
		FromUsername:    "bob",
		FromIdentityPub: otherPub,
	})

	c, _ := contactNamed(st, "bob")
	if !c.LastAckAt.IsZero() {
		t.Error("a probe_ack with a non-matching key must not update LastAckAt")
	}
}

func TestDispatchInviteDeclinedPromptsWhenAllDeclined(t *testing.T) {
	st, _ := newTestState(t, "alice")
	alicePub, _, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	room := &chat.RoomState{
		GroupID:    "room-1",
		MyUsername: "alice",
		MyKey:      client.MemberKeyOf(alicePub),
		// No Users field set: the zero value (nobody online) still means "no other
		// member connected" for AnyoneJoined(), which excludes MyUsername anyway.
		Members: []shared.MemberInfo{
			{Username: "alice", IdentityPub: alicePub},
			{Username: "bob", IdentityPub: bobPub},
		},
	}
	prompted := false
	room.OnNoJoinPrompt = func() { prompted = true }
	st.RegisterRoom(room)

	if isInvite := Dispatch(t.Context(), st, shared.KnockPayload{
		Type:            "invite_declined",
		GroupID:         "room-1",
		FromUsername:    "bob",
		FromIdentityPub: bobPub,
	}); isInvite {
		t.Error("invite_declined is not a room invite")
	}

	if !room.MemberLeft(client.MemberKeyOf(bobPub)) {
		t.Error("bob should have been marked with a gray state (declined)")
	}
	if !prompted {
		t.Error("with the only invitee declining and nobody ever joined, the host must be asked at once")
	}
}

// TestDispatchInviteDeclinedFromNonInviteeIsIgnored: a decline is applied
// only for a member actually invited, identified by its identity key:
// a knock from someone else carrying the same username changes nothing.
func TestDispatchInviteDeclinedFromNonInviteeIsIgnored(t *testing.T) {
	st, _ := newTestState(t, "alice")
	alicePub, _, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	impostorPub, _, _ := ed25519.GenerateKey(rand.Reader)
	room := &chat.RoomState{
		GroupID:    "room-1",
		MyUsername: "alice",
		MyKey:      client.MemberKeyOf(alicePub),
		Members: []shared.MemberInfo{
			{Username: "alice", IdentityPub: alicePub},
			{Username: "bob", IdentityPub: bobPub},
		},
	}
	prompted := false
	room.OnNoJoinPrompt = func() { prompted = true }
	st.RegisterRoom(room)

	Dispatch(t.Context(), st, shared.KnockPayload{
		Type:            "invite_declined",
		GroupID:         "room-1",
		FromUsername:    "bob",
		FromIdentityPub: impostorPub,
	})

	if room.MemberLeft(client.MemberKeyOf(bobPub)) || room.MemberLeft(client.MemberKeyOf(impostorPub)) {
		t.Error("a decline from a key not invited must mark nobody")
	}
	if prompted {
		t.Error("a decline from a key not invited must not ask the host")
	}
}

func TestDispatchInviteDeclinedUnknownRoomIsNoOp(t *testing.T) {
	st, _ := newTestState(t, "alice")
	// No room registered with this GroupID: must not panic.
	Dispatch(t.Context(), st, shared.KnockPayload{Type: "invite_declined", GroupID: "does-not-exist", FromUsername: "bob"})
}

func TestDispatchWakeTriggersReconnect(t *testing.T) {
	st, _ := newTestState(t, "alice")
	room := &chat.RoomState{GroupID: "room-1", MyUsername: "alice"}
	st.RegisterRoom(room)

	if isInvite := Dispatch(t.Context(), st, shared.KnockPayload{Type: "wake", GroupID: "room-1"}); isInvite {
		t.Error("wake is not a room invite")
	}
	// TriggerReconnect with a nil Cli only marks the attempt: nothing to
	// observe here except the absence of a panic (see
	// TestDispatchWakeUnknownRoomIsNoOp for the negative branch).
}

func TestDispatchProbePingRespondsWhenAddressMatches(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, _ := keystore.New("bob")
	card, _ := bob.OwnCard()
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.KS.AddContact(c)
	bobPub := ed25519.PublicKey(bob.IdentityPubKey())
	addr := st.AddressFromPub(bobPub)
	if addr == "" {
		t.Fatal("no address for the contact")
	}

	Dispatch(t.Context(), st, shared.KnockPayload{
		Type: "probe_ping", FromUsername: "bob", FromIdentityPub: bobPub, FromAddr: addr,
	})

	if _, _, seen, _ := st.ContactStatus(bobPub); seen == nil || !*seen {
		t.Error("seenByPeer should be true after a probe_ping with a matching address")
	}
}

func TestDispatchProbePingIgnoresAddressMismatch(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})

	Dispatch(t.Context(), st, shared.KnockPayload{
		Type: "probe_ping", FromUsername: "bob", FromIdentityPub: bobPub, FromAddr: "wrong-address",
	})

	if _, _, seen, _ := st.ContactStatus(bobPub); seen != nil && *seen {
		t.Error("a non-matching address must not mark the contact as 'seen by'")
	}
}

func TestDispatchProbePingUnknownContactIsNoop(t *testing.T) {
	st, _ := newTestState(t, "alice")
	fantasmaPub, _, _ := ed25519.GenerateKey(rand.Reader)
	// Must not panic nor have any visible effect.
	Dispatch(t.Context(), st, shared.KnockPayload{Type: "probe_ping", FromUsername: "ghost", FromIdentityPub: fantasmaPub})
}

func TestDispatchRelRotateMalformedPayloadIsIgnored(t *testing.T) {
	st, _ := newTestState(t, "alice")
	// RelRotate missing: must return without panicking.
	Dispatch(t.Context(), st, shared.KnockPayload{Type: "rel_identity_rotate", FromUsername: "bob"})
}

func TestDispatchWakeUnknownRoomIsNoOp(t *testing.T) {
	st, _ := newTestState(t, "alice")
	Dispatch(t.Context(), st, shared.KnockPayload{Type: "wake", GroupID: "does-not-exist"})
}

// contactNamed returns the only contact named username: test-only
// helper: production code identifies contacts by identity key.
func contactNamed(st *appstate.State, username string) (keystore.Contact, bool) {
	for _, c := range st.KS.ContactsSnapshot() {
		if c.Username == username {
			return c, true
		}
	}
	return keystore.Contact{}, false
}
