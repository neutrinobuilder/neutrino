package chat

import (
	"context"
	"testing"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

func TestAppendLineAndSnapshotLines(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.AppendLine(&Line{System: true, Text: "first"})
	r.AppendLine(&Line{System: true, Text: "second", Timestamp: "already-set"})

	lines := r.SnapshotLines()
	if len(lines) != 2 {
		t.Fatalf("SnapshotLines: %d lines, want 2", len(lines))
	}
	if lines[0].Timestamp == "" {
		t.Error("AppendLine must set Timestamp when missing")
	}
	if lines[1].Timestamp != "already-set" {
		t.Error("AppendLine must not overwrite an existing Timestamp")
	}

	// SnapshotLines must return a COPY: changing the returned slice must not
	// touch the internal state.
	lines[0] = nil
	if r.SnapshotLines()[0] == nil {
		t.Error("SnapshotLines must return an independent copy")
	}
}

func TestSetOnEventFiresOnAppendLine(t *testing.T) {
	r := newTestRoomState(t, "alice")
	var got *Event
	r.SetOnEvent(func(ev Event) { got = &ev })

	l := &Line{Text: "hello"}
	r.AppendLine(l)

	if got == nil || got.Line != l {
		t.Error("the OnEvent callback must receive the line just added")
	}

	r.SetOnEvent(nil)
	r.AppendLine(&Line{Text: "other"}) // must not panic without a callback
}

func TestAddMemberIdempotent(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if !r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")}) {
		t.Error("the first addition must return true")
	}
	if r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")}) {
		t.Error("a member already present must not be added twice")
	}
	if got := r.MembersSnapshot(); len(got) != 1 {
		t.Errorf("Members = %d, want 1", len(got))
	}
}

// TestAddMemberKeepsHomonymsApart: two members with the same username but
// different identity keys are both added: members are deduplicated by
// key, never by name.
func TestAddMemberKeepsHomonymsApart(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if !r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob-1")}) {
		t.Fatal("the first addition must return true")
	}
	if !r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob-2")}) {
		t.Error("a namesake with a different key is a distinct member")
	}
	if r.AddMember(shared.MemberInfo{Username: "roberto", IdentityPub: testPub("bob-1")}) {
		t.Error("the same key under another name is the same member")
	}
	if r.AddMember(shared.MemberInfo{Username: "no-key"}) {
		t.Error("a member without an identity key must never be added")
	}
	if got := r.MembersSnapshot(); len(got) != 2 {
		t.Errorf("Members = %d, want 2", len(got))
	}
}

func TestInvitedKeysExcludesSelf(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.AddMember(shared.MemberInfo{Username: "alice", IdentityPub: testPub("alice")})
	r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
	r.AddMember(shared.MemberInfo{Username: "carol", IdentityPub: testPub("carol")})

	got := r.InvitedKeys()
	if len(got) != 2 || got[0] != testKey("bob") || got[1] != testKey("carol") {
		t.Errorf("InvitedKeys = %v, want the keys of bob and carol", got)
	}
}

func TestSetMemberStateAndMemberLeft(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if r.MemberLeft(testKey("bob")) {
		t.Error("a member never seen disconnecting must not be 'left' (default: crash)")
	}
	for _, reason := range []string{"left", "declined", "banned"} {
		r.SetMemberState(testKey("bob"), reason)
		if !r.MemberLeft(testKey("bob")) {
			t.Errorf("reason=%q must give MemberLeft=true", reason)
		}
	}
	r.SetMemberState(testKey("bob"), "something-else")
	if r.MemberLeft(testKey("bob")) {
		t.Error("a reason other than left/declined/banned must give MemberLeft=false (crash)")
	}
}

func TestAnyoneJoined(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if r.AnyoneJoined() {
		t.Error("nobody connected: AnyoneJoined must be false")
	}
	r.addOnline(r.MyKey)
	if r.AnyoneJoined() {
		t.Error("only ourselves connected: AnyoneJoined must be false")
	}
	r.addOnline(testKey("bob"))
	if !r.AnyoneJoined() {
		t.Error("another member connected: AnyoneJoined must be true")
	}
	r.removeOnline(testKey("bob"))
	if !r.AnyoneJoined() {
		t.Error("a member joined and left: AnyoneJoined must stay true")
	}
}

func TestAllInvitedDeclined(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if r.AllInvitedDeclined() {
		t.Error("no invitees: AllInvitedDeclined must be false")
	}
	r.AddMember(shared.MemberInfo{Username: "alice", IdentityPub: testPub("alice")})
	r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
	r.AddMember(shared.MemberInfo{Username: "carol", IdentityPub: testPub("carol")})

	r.SetMemberState(testKey("bob"), "declined")
	if r.AllInvitedDeclined() {
		t.Error("only one invitee of two declined: must stay false")
	}
	r.SetMemberState(testKey("carol"), "declined")
	if !r.AllInvitedDeclined() {
		t.Error("every invitee declined: must become true")
	}
}

func TestTryMarkNoJoinPromptedOnlyOnce(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if !r.TryMarkNoJoinPrompted() {
		t.Error("the first call must return true")
	}
	if r.TryMarkNoJoinPrompted() {
		t.Error("a second call without a reset must return false")
	}
	r.ResetNoJoinPrompted()
	if !r.TryMarkNoJoinPrompted() {
		t.Error("after ResetNoJoinPrompted it must be available again")
	}
}

func TestHostMembership(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.HostKey = testKey("bob")
	if r.HostedHere() {
		t.Error("a room hosted by bob reported as hosted here")
	}
	r.HostKey = r.MyKey
	if !r.HostedHere() {
		t.Error("a room hosted by this device not reported as hosted here")
	}
	r.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
	if !r.IsMember(testKey("bob")) || r.IsMember(testKey("carol")) {
		t.Error("IsMember does not follow the membership")
	}
	r.SetMemberState(testKey("bob"), "banned")
	if !r.IsBanned(testKey("bob")) {
		t.Error("IsBanned false after a ban")
	}
}

func TestStartPingRejectsWhileSessionActive(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if !r.StartPing(3, 100) {
		t.Fatal("the first ping session must be able to start")
	}
	if r.StartPing(3, 200) {
		t.Error("a second session must not start until the first has ended")
	}
	if len(r.pingPending) != 3 {
		t.Errorf("pingPending: %d entries, want 3", len(r.pingPending))
	}
}

func TestTriggerReconnectCooldown(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if !r.TriggerReconnect() {
		t.Error("the first TriggerReconnect must succeed")
	}
	if r.TriggerReconnect() {
		t.Error("an immediate second TriggerReconnect must be blocked by the cooldown")
	}
	r.lastWakeActedAt = time.Now().Add(-wakeCooldown - time.Second)
	if !r.TriggerReconnect() {
		t.Error("after the cooldown expires, TriggerReconnect must succeed again")
	}
}

// A wake arriving while frames are flowing is ignored; once the room has
// been silent for wakeCooldown it reconnects.
func TestTriggerReconnectOnWakeSkipsActiveRoom(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.lastActivityAt.Store(time.Now().UnixNano())
	if r.TriggerReconnectOnWake() {
		t.Error("a wake on a room with a recent frame must be ignored")
	}
	r.lastActivityAt.Store(time.Now().Add(-wakeCooldown - time.Second).UnixNano())
	if !r.TriggerReconnectOnWake() {
		t.Error("a wake on a silent room must reconnect")
	}
}

func TestForceReconnectSetsRekeyFlag(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if r.rekeyOnNextInit.Load() {
		t.Fatal("precondition: rekeyOnNextInit must start false")
	}
	r.ForceReconnect()
	if !r.rekeyOnNextInit.Load() {
		t.Error("ForceReconnect must set rekeyOnNextInit")
	}
}

// newPromoteRoomState is a RoomState in room g1 with member bob (u-bob),
// whose device the host showed when withDevice.
func newPromoteRoomState(t *testing.T, withDevice bool) *RoomState {
	t.Helper()
	dev, _ := keymodel.GenerateDeviceKey()
	cli := client.New("127.0.0.1", 0, "alice", "g1", false, client.DeviceAuth{
		Sign:         func(msg []byte) (keymodel.HybridSig, error) { return dev.Sign(msg), nil },
		VerifyMember: func([]byte, keymodel.Member) bool { return true },
	})
	cli.Conn = newTestWSConn(t)
	cli.RegisterUser("u-bob", "bob", testPub("bob"))
	if withDevice {
		seed := make([]byte, 32)
		seed[0] = 3
		root, _ := keymodel.RootFromSeed(seed)
		bobDev, _ := keymodel.GenerateDeviceKey()
		m, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, bobDev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()
		if !cli.RegisterMember("u-bob", m) {
			t.Fatal("bob refused")
		}
	}
	return &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice", MyKey: testKey("alice")}
}

func TestSendRelPromoteFalseWhenDeviceUnknown(t *testing.T) {
	r := newPromoteRoomState(t, false)
	if r.SendRelPromote(t.Context(), "u-bob", testKey("bob"), "card") {
		t.Error("SendRelPromote must return false while the member's device is not recognized")
	}
}

func TestSendRelPromoteFinalizesWhenPeerAlreadyPromoted(t *testing.T) {
	r := newPromoteRoomState(t, true)
	r.promotions = map[shared.HexKey]*Promotion{testKey("bob"): {PeerPromoted: true, PeerCard: "bob-card"}}
	var finalizedWith shared.HexKey
	var finalizedCard string
	r.OnFinalizePromotion = func(key shared.HexKey, card string) error {
		finalizedWith, finalizedCard = key, card
		return nil
	}
	if !r.SendRelPromote(t.Context(), "u-bob", testKey("bob"), "alice-card") {
		t.Fatal("SendRelPromote with the member's device recognized must return true")
	}
	if finalizedWith != testKey("bob") || finalizedCard != "bob-card" {
		t.Error("if the peer had already promoted, the promotion must complete at once with its card")
	}
	if _, ok := r.promotions[testKey("bob")]; ok {
		t.Error("a completed promotion must be forgotten")
	}
}

func TestSendRelPromoteWithoutPeerPromotionDoesNotFinalize(t *testing.T) {
	r := newPromoteRoomState(t, true)
	finalized := false
	r.OnFinalizePromotion = func(shared.HexKey, string) error { finalized = true; return nil }
	r.SendRelPromote(t.Context(), "u-bob", testKey("bob"), "alice-card")
	if finalized {
		t.Error("without a promotion already received from the peer, it must not complete")
	}
	if p := r.promotions[testKey("bob")]; p == nil || !p.MyPromoteSent {
		t.Error("MyPromoteSent must be set")
	}
}

func TestApplyRelPromoteInvalidIsDropped(t *testing.T) {
	r := newPromoteRoomState(t, true)
	r.ApplyRelPromote("u-bob", "any-payload")
	if _, ok := r.promotions[testKey("bob")]; ok {
		t.Error("an invalid rel_promote must not create a promotion")
	}
}

func TestAckedByForUnknownMsgIDReturnsNil(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if got := r.AckedByFor(999); got != nil {
		t.Error("a msgID never tracked must return nil")
	}
}

func TestRegisterSentLineAndRegisterAck(t *testing.T) {
	r := newTestRoomState(t, "alice")
	line := &Line{MsgID: 42, Own: true}
	r.registerSentLine(line)

	if got := r.registerAck(999, testKey("bob")); got != nil {
		t.Error("an unknown msgID must find no line")
	}

	got := r.registerAck(42, testKey("bob"))
	if got != line {
		t.Fatal("registerAck must return the tracked line")
	}
	if !got.AckedBy[testKey("bob")] {
		t.Error("bob must be in AckedBy after the ack")
	}
	acked := r.AckedByFor(42)
	if !acked[testKey("bob")] {
		t.Error("AckedByFor must mirror the same state")
	}

	// The map returned by AckedByFor must be a copy.
	acked[testKey("carol")] = true
	if r.AckedByFor(42)[testKey("carol")] {
		t.Error("AckedByFor must return an independent copy")
	}
}
