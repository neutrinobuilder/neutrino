package chat

import (
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// newTestWSConn opens a real WS connection to a test server that only
// reads and discards, as newTestWSConn in internal/client/client_test.go:
// it lets the fire-and-forget goroutines started by Dispatch
// (SendMsgAck/SendPongProbe/SendSenderKey), which write directly on
// Client.Conn, complete without a panic.
func newTestWSConn(t *testing.T) *websocket.Conn {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn
}

// testPub is a deterministic identity key per name, so each test member
// has its own key and homonyms can be built on purpose.
func testPub(name string) ed25519.PublicKey {
	seed := sha256.Sum256([]byte("test-identity:" + name))
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

// testKey is the member key of testPub(name).
func testKey(name string) shared.HexKey {
	return client.MemberKeyOf(testPub(name))
}

// testMemberEntry is an init/user_joined entry for a member named name
// whose identity key is testPub(keyName).
func testMemberEntry(uid, name, keyName string) map[string]any {
	return map[string]any{
		"user_id":      uid,
		"username":     name,
		"session_pub":  "",
		"identity_pub": base64.StdEncoding.EncodeToString(testPub(keyName)),
	}
}

func newTestRoomState(t *testing.T, myUsername string) *RoomState {
	t.Helper()
	cli := client.New("127.0.0.1", 0, myUsername, "", false, client.DeviceAuth{})
	cli.Conn = newTestWSConn(t)
	return &RoomState{
		Cli:        cli,
		Ctx:        context.Background(),
		MyUsername: myUsername,
		MyKey:      testKey(myUsername),
	}
}

func TestParseMsgID(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want uint64
	}{
		{"valid decimal string", "12345678901234", 12345678901234},
		{"zero", "0", 0},
		{"empty string", "", 0},
		{"not numeric", "abc", 0},
		// A JSON number (float64), not a string, must be treated as missing, never
		// interpreted blindly.
		{"JSON number instead of string", float64(42), 0},
		{"nil", nil, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseMsgID(c.in); got != c.want {
				t.Errorf("parseMsgID(%v) = %d, want %d", c.in, got, c.want)
			}
		})
	}
}

func TestDispatchInitRegistersUsersAndReturnsEvent(t *testing.T) {
	r := newTestRoomState(t, "alice")
	raw := map[string]any{
		"type": "init",
		"users": []any{
			testMemberEntry("u-bob", "bob", "bob"),
			testMemberEntry("u-carol", "carol", "carol"),
			map[string]any{"user_id": "u-nokey", "username": "nokey"}, // without identity_pub: dropped
		},
	}
	ev := r.Dispatch(raw)
	if !ev.UsersChanged {
		t.Error("want UsersChanged true after init")
	}
	if users := r.OnlineSnapshot(); len(users) != 2 || users[0] != testKey("bob") || users[1] != testKey("carol") {
		t.Errorf("online = %v, want the keys of bob and carol", users)
	}
	if r.Cli.LookupMemberKey("u-bob") != testKey("bob") {
		t.Error("RegisterUser not applied for bob")
	}
	if r.MemberName(testKey("bob")) != "bob" {
		t.Errorf("MemberName(bob) = %q", r.MemberName(testKey("bob")))
	}
}

// TestDispatchKeepsHomonymMembersApart: two members with the same
// username but different identity keys are two distinct members, both
// online, each acked separately, displayed with a fingerprint suffix.
func TestDispatchKeepsHomonymMembersApart(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.Dispatch(map[string]any{
		"type": "init",
		"users": []any{
			testMemberEntry("u-bob1", "bob", "bob-1"),
			testMemberEntry("u-bob2", "bob", "bob-2"),
		},
	})
	if users := r.OnlineSnapshot(); len(users) != 2 {
		t.Fatalf("online = %v, want due membri distinti", users)
	}
	n1, n2 := r.MemberName(testKey("bob-1")), r.MemberName(testKey("bob-2"))
	if n1 == n2 || !strings.HasPrefix(n1, "bob ·") || !strings.HasPrefix(n2, "bob ·") {
		t.Errorf("names not disambiguated: %q / %q", n1, n2)
	}
	line := &Line{Own: true, MsgID: 5, Text: "hello"}
	r.registerSentLine(line)
	r.Dispatch(map[string]any{"type": "msg_ack", "from_user_id": "u-bob1", "msg_id": "5"})
	r.Dispatch(map[string]any{"type": "msg_ack", "from_user_id": "u-bob2", "msg_id": "5"})
	if len(line.AckedBy) != 2 {
		t.Errorf("AckedBy = %v, want due ack distinti", line.AckedBy)
	}
	r.Dispatch(map[string]any{"type": "user_left", "user_id": "u-bob1", "reason": "left"})
	if !r.MemberLeft(testKey("bob-1")) || r.MemberLeft(testKey("bob-2")) {
		t.Error("a namesake leaving must not touch the other")
	}
	if users := r.OnlineSnapshot(); len(users) != 1 || users[0] != testKey("bob-2") {
		t.Errorf("online = %v, want only the second bob", users)
	}
	// A member named like us is told apart from us too.
	r.SetMemberLabel(testKey("alice-other"), "alice")
	if got := r.MemberName(testKey("alice-other")); !strings.HasPrefix(got, "alice ·") {
		t.Errorf("MemberName(namesake of self) = %q, want a fingerprint suffix", got)
	}
}

func TestDispatchUserJoinedAppendsUserAndSystemLine(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.addOnline(testKey("alice"))

	ev := r.Dispatch(map[string]any{
		"type":         "user_joined",
		"user_id":      "u-bob",
		"username":     "bob",
		"session_pub":  "",
		"identity_pub": base64.StdEncoding.EncodeToString(testPub("bob")),
	})
	if !ev.UsersChanged {
		t.Error("UsersChanged want true")
	}
	if ev.Line == nil || !ev.Line.System {
		t.Fatal("want a system line for the join")
	}
	if users := r.OnlineSnapshot(); len(users) != 2 || users[1] != testKey("bob") {
		t.Errorf("online = %v, want alice e bob", users)
	}
	if r.Cli.LookupMemberKey("u-bob") != testKey("bob") {
		t.Error("RegisterUser not applied")
	}
}

func TestDispatchUserJoinedWithoutIdentityIsIgnored(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ev := r.Dispatch(map[string]any{"type": "user_joined", "user_id": "u-x", "username": "x"})
	if ev.UsersChanged || ev.Line != nil || len(r.OnlineSnapshot()) != 0 {
		t.Errorf("a join without identity_pub must be ignored, got %+v", ev)
	}
}

func TestDispatchUserLeftRemovesUserAndSetsMemberState(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.addOnline(testKey("alice"))
	r.addOnline(testKey("bob"))
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))

	ev := r.Dispatch(map[string]any{
		"type":    "user_left",
		"user_id": "u-bob",
		"reason":  "left",
	})
	if !ev.UsersChanged {
		t.Error("UsersChanged want true")
	}
	if users := r.OnlineSnapshot(); len(users) != 1 || users[0] != testKey("alice") {
		t.Errorf("online = %v, want only alice", users)
	}
	if !r.MemberLeft(testKey("bob")) {
		t.Error("bob should be 'left' (gray name) after user_left with reason=left")
	}
}

// TestDispatchUserLeftUnknownUserIDIsNoOp: a user_left for a session never
// registered (or already superseded by a reconnection under a newer
// userID) changes nothing.
func TestDispatchUserLeftUnknownUserIDIsNoOp(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.addOnline(testKey("alice"))
	ev := r.Dispatch(map[string]any{"type": "user_left", "user_id": "u-never-registered"})
	if users := r.OnlineSnapshot(); len(users) != 1 || users[0] != testKey("alice") {
		t.Errorf("online = %v, want only alice", users)
	}
	if ev.Line != nil || ev.UsersChanged {
		t.Errorf("want an empty Event{}, got %+v", ev)
	}
}

// TestDispatchUserLeftSupersededSessionKeepsMemberOnline: the member has
// reconnected under a new userID before the user_left of the old session
// arrives: it stays online.
func TestDispatchUserLeftSupersededSessionKeepsMemberOnline(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.Dispatch(map[string]any{"type": "user_joined", "user_id": "u-bob-old", "username": "bob", "identity_pub": base64.StdEncoding.EncodeToString(testPub("bob"))})
	r.Dispatch(map[string]any{"type": "user_joined", "user_id": "u-bob-new", "username": "bob", "identity_pub": base64.StdEncoding.EncodeToString(testPub("bob"))})
	r.Dispatch(map[string]any{"type": "user_left", "user_id": "u-bob-old", "reason": "lost"})
	if !r.IsOnline(testKey("bob")) {
		t.Error("reconnected bob must stay online after the user_left of the superseded session")
	}
}

func TestDispatchSenderKeyGarbagePayloadDoesNotPanic(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ev := r.Dispatch(map[string]any{
		"type":         "sender_key",
		"from_user_id": "u-bob",
		"payload":      "not-a-valid-ecies-payload",
	})
	if ev.Line != nil || ev.UsersChanged || ev.AckedLine != nil {
		t.Errorf("want an empty Event{}, got %+v", ev)
	}
}

func TestDispatchMsgAckUnknownIsNoOp(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ev := r.Dispatch(map[string]any{
		"type":         "msg_ack",
		"from_user_id": "u-bob",
		"msg_id":       "999",
	})
	if ev.AckedLine != nil {
		t.Error("an ack for a msg_id never tracked must not produce AckedLine")
	}
}

func TestDispatchMsgAckKnownIncrementsCount(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
	r.Cli.RegisterUser("u-carol", "carol", testPub("carol"))
	line := &Line{Own: true, MsgID: 42, Text: "hello"}
	r.registerSentLine(line)

	ev := r.Dispatch(map[string]any{
		"type":         "msg_ack",
		"from_user_id": "u-bob",
		"msg_id":       "42",
	})
	if ev.AckedLine != line {
		t.Fatal("AckedLine must point to the same recorded line")
	}
	if len(line.AckedBy) != 1 || !line.AckedBy[testKey("bob")] {
		t.Errorf("AckedBy = %v, want {bob}", line.AckedBy)
	}

	// A second ack from a different member adds another username.
	r.Dispatch(map[string]any{"type": "msg_ack", "from_user_id": "u-carol", "msg_id": "42"})
	if len(line.AckedBy) != 2 || !line.AckedBy[testKey("carol")] {
		t.Errorf("AckedBy after the second ack = %v, want {bob, carol}", line.AckedBy)
	}
}

// TestDispatchMsgAckUnresolvedUserIsNoOp: registerAck needs a resolved
// username, not only a non-empty from_user_id. An ack from a session never
// recorded in userNameByID (LookupUsername returns "") gives no AckedLine,
// even with a tracked msg_id. It does not happen in production
// (init/user_joined always record the sender before it can send an ack),
// but the function must stay safe.
func TestDispatchMsgAckUnresolvedUserIsNoOp(t *testing.T) {
	r := newTestRoomState(t, "alice")
	line := &Line{Own: true, MsgID: 7, Text: "hello"}
	r.registerSentLine(line)

	ev := r.Dispatch(map[string]any{
		"type":         "msg_ack",
		"from_user_id": "u-never-registered",
		"msg_id":       "7",
	})
	if ev.AckedLine != nil {
		t.Error("an ack from a user_id never resolved must not produce AckedLine")
	}
	if len(line.AckedBy) != 0 {
		t.Errorf("AckedBy must not change, got %v", line.AckedBy)
	}
}

// TestHandleIncomingMessageUnlocksBufferedCascade, the Android counterpart
// of the desktop test of the same name (internal/client/tui/
// msgbuffer_test.go): idx0 processed at once, idx2 arriving out of order
// held without being shown, idx1 arriving later unlocks itself AND, in
// cascade, the buffered idx2: two lines returned at once, never a
// fast-forward.
func TestHandleIncomingMessageUnlocksBufferedCascade(t *testing.T) {
	senderKey := make([]byte, 32)
	if _, err := rand.Read(senderKey); err != nil {
		t.Fatal(err)
	}
	chain0 := shared.InitChainKey(senderKey)
	keyID := "keyid-cascade-android"

	r := newTestRoomState(t, "me")
	r.Cli.SeedPeerChainForTest(keyID, chain0, 0)

	texts := []string{"one", "two", "three"}
	frames := make([]map[string]any, len(texts))
	chain := chain0
	for i, text := range texts {
		enc, err := client.EncryptTestSealedFrame(chain, uint64(i), "bob", text)
		if err != nil {
			t.Fatalf("EncryptTestSealedFrame(idx=%d): %v", i, err)
		}
		frames[i] = map[string]any{"kid": keyID, "text": enc, "idx": float64(i)}
		_, next := shared.DeriveChainStep(chain)
		chain = next
	}

	lines0 := r.handleIncomingMessage(frames[0])
	if len(lines0) != 1 || lines0[0].Text != "one" {
		t.Fatalf("idx0 in order: want 1 line \"one\", got %#v", lines0)
	}

	linesOOO := r.handleIncomingMessage(frames[2])
	if len(linesOOO) != 0 {
		t.Fatalf("idx2 out of order: want 0 lines (buffered), got %d", len(linesOOO))
	}

	lines1 := r.handleIncomingMessage(frames[1])
	if len(lines1) != 2 {
		t.Fatalf("idx1 must also unlock idx2 in cascade: want 2 lines, got %d", len(lines1))
	}
	if lines1[0].Text != "two" || lines1[1].Text != "three" {
		t.Errorf("wrong cascade order/text: want [two three], got [%q %q]", lines1[0].Text, lines1[1].Text)
	}
}

// selfEchoFrameFromSentAndroid builds the "message" frame the server sends
// back to the sender (self-echo, roomDelivery.Dispatch) from the EXACT
// frame captured on the outgoing wire; mirror of
// internal/client/tui/selfecho_buffer_test.go.
func selfEchoFrameFromSentAndroid(sent map[string]any, gseq uint64, selfUserID string) map[string]any {
	return map[string]any{
		"kid":          sent["kid"],
		"text":         sent["text"],
		"idx":          sent["idx"],
		"mseq":         sent["mseq"],
		"gseq":         float64(gseq),
		"msg_id":       sent["msg_id"],
		"from_user_id": selfUserID,
		"timestamp":    time.Now().UTC().Format(time.RFC3339Nano),
	}
}

// nextChatFrame returns the next chat-message frame written to the wire,
// skipping control frames (those with a "type", e.g. the self_relay_ack a
// processed self-echo sends from its own goroutine, which may land before
// the next message).
func nextChatFrame(t *testing.T, frames <-chan map[string]any) map[string]any {
	t.Helper()
	for {
		select {
		case f := <-frames:
			if _, control := f["type"]; !control {
				return f
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for a message frame")
			return nil
		}
	}
}

// TestSelfEchoDoesNotGetStuckInReorderBuffer: in a two-member room our own
// text must keep appearing in our window from the second message on.
// handleIncomingMessage must recognize our self-echo (Client.HasSentText)
// BEFORE the Client.ExpectedIdx gate, which tracks only a PEER's chain
// ratchet (StorePeerSenderKey/DecryptMsg) and never our own senderKeyID:
// otherwise known stays false and the self-echo is buffered forever.
func TestSelfEchoDoesNotGetStuckInReorderBuffer(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", true, client.DeviceAuth{})
	conn, frames := newCapturingWSConn(t)
	cli.Conn = conn
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "me"}

	const selfUserID = "self-session-id"

	if _, err := cli.Send(context.Background(), "first"); err != nil {
		t.Fatalf("Send #1: %v", err)
	}
	sent1 := nextChatFrame(t, frames)
	lines1 := r.handleIncomingMessage(selfEchoFrameFromSentAndroid(sent1, 1, selfUserID))
	if len(lines1) != 1 || lines1[0].Text != "first" || lines1[0].Username != "me" {
		t.Fatalf("self-echo #1: want 1 line (\"first\", me), got %#v", lines1)
	}

	if _, err := cli.Send(context.Background(), "second"); err != nil {
		t.Fatalf("Send #2: %v", err)
	}
	sent2 := nextChatFrame(t, frames)
	lines2 := r.handleIncomingMessage(selfEchoFrameFromSentAndroid(sent2, 2, selfUserID))
	if len(lines2) != 1 || lines2[0].Text != "second" || lines2[0].Username != "me" {
		t.Fatalf("self-echo #2: want 1 line (\"second\", me), got %#v (buffered instead of shown: %v)", lines2, r.msgBuffer)
	}
}

// TestDispatchMessageUnknownKeyIsBuffered covers the reorder buffer (as
// handleIncomingMessage in tui.go): a key never seen (Client.ExpectedIdx:
// known=false) is buffered like any out-of-sequence arrival until
// StorePeerSenderKey records it, never an immediate fallback line: no
// fast-forward or premature processing, as in the DH ratchet.
func TestDispatchMessageUnknownKeyIsBuffered(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ev := r.Dispatch(map[string]any{
		"type": "message",
		"data": map[string]any{
			"kid":  "keyid-never-seen",
			"text": "!!! not decryptable !!!",
			"idx":  float64(0),
		},
	})
	if len(ev.Lines) != 0 {
		t.Fatalf("want no line (buffered), got %d", len(ev.Lines))
	}
}

// TestDispatchMessageBehindChainAck covers an arrival behind the chain
// (idx < expected): unlike a key never seen (above, buffered without an
// ack), one already shown gets an ack again, because the ORIGINAL ack
// may be the one that was lost; one never shown, such as the backlog of
// a member back with a new session whose chain starts after it, gets
// none, so that its sender re-encrypts it under a new generation.
func TestDispatchMessageBehindChainAck(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	conn, frames := newCapturingWSConn(t)
	cli.Conn = conn
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice", MyKey: testKey("alice")}
	senderKey := make([]byte, 32)
	rand.Read(senderKey)
	keyID := "keyid-behind"
	// expected=1: the incoming idx=0 is behind the chain.
	r.Cli.SeedPeerChainForTest(keyID, shared.InitChainKey(senderKey), 1)
	behind := func() Event {
		return r.Dispatch(map[string]any{
			"type": "message",
			"data": map[string]any{
				"kid":          keyID,
				"text":         "anything, never decrypted",
				"idx":          float64(0),
				"from_user_id": "u-bob",
				"msg_id":       "7",
			},
		})
	}
	ackFor := func(wait time.Duration) bool {
		for {
			select {
			case f := <-frames:
				if f["type"] == "msg_ack" {
					return true
				}
			case <-time.After(wait):
				return false
			}
		}
	}

	if ev := behind(); len(ev.Lines) != 0 {
		t.Fatalf("want no line, got %d", len(ev.Lines))
	}
	if ackFor(200 * time.Millisecond) {
		t.Fatal("ack for a message behind the chain never shown")
	}

	r.seenMsgIDs.Seen(7)
	if ev := behind(); len(ev.Lines) != 0 {
		t.Fatalf("want no line for one already shown, got %d", len(ev.Lines))
	}
	if !ackFor(2 * time.Second) {
		t.Fatal("no ack again for a message already shown")
	}
}

// TestDispatchMessageDeviceSignature, the Android counterpart of the
// desktop tests (tui_test.go): a message signed by the device the host
// showed for its sender is valid and tagged with that device; one signed
// by another device is invalid, without a tag; before the sender's
// device is known it is pending.
func TestDispatchMessageDeviceSignature(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := keymodel.GenerateDeviceKey()
	wrong, _ := keymodel.GenerateDeviceKey()
	member, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()

	send := func(withDevice bool, signer *keymodel.DeviceKey) *Line {
		t.Helper()
		cli := client.New("127.0.0.1", 0, "me", "g1", false, client.DeviceAuth{VerifyMember: func([]byte, keymodel.Member) bool { return true }})
		cli.Conn = newTestWSConn(t)
		r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "me", MyKey: testKey("me")}
		r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
		if withDevice && !r.Cli.RegisterMember("u-bob", member) {
			t.Fatal("member refused")
		}
		senderKey := make([]byte, 32)
		rand.Read(senderKey)
		chain0 := shared.InitChainKey(senderKey)
		r.Cli.SeedPeerChainForTest("k", chain0, 0)
		enc, err := client.EncryptTestSealedFrame(chain0, 0, "bob", "hello")
		if err != nil {
			t.Fatal(err)
		}
		ev := r.Dispatch(map[string]any{"type": "message", "data": map[string]any{
			"kid": "k", "text": enc, "from_user_id": "u-bob", "idx": float64(0),
			"sig": keymodel.EncodeSig(signer.Sign(keymodel.RoomMsgMsg("g1", "k", 0, 0, 0, enc))),
		}})
		if len(ev.Lines) == 0 || ev.Lines[0].Text != "hello" {
			t.Fatal("want the line")
		}
		return ev.Lines[0]
	}
	if l := send(true, dev); l.SigStatus != SigValid || l.DeviceTag != DeviceTagOf(dev.Public()) {
		t.Fatalf("valid: status=%v tag=%q", l.SigStatus, l.DeviceTag)
	}
	if l := send(true, wrong); l.SigStatus != SigInvalid || l.DeviceTag != "" {
		t.Fatalf("other device: status=%v tag=%q", l.SigStatus, l.DeviceTag)
	}
	if l := send(false, dev); l.SigStatus != SigPending {
		t.Fatalf("device unknown: status=%v, want pending", l.SigStatus)
	}
}

func TestDispatchGroupMemberAddedOnlyFromHost(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.HostKey = testKey("host")
	r.Cli.RegisterUser("u-host", "host", testPub("host"))
	r.Cli.RegisterUser("u-intruder", "intruder", testPub("intruder"))

	member := shared.MemberInfo{Username: "dave", IdentityPub: testPub("dave")}
	payloadJSON, err := json.Marshal(groupMemberAddedPayload{Member: member})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	// From a sender that is not the host: silently dropped, no new member.
	if l := r.applyGroupMemberAdded("u-intruder", "10:00", string(payloadJSON)); l != nil {
		t.Error("an announcement from a non-host must be dropped")
	}

	// From the same host: applied.
	l := r.applyGroupMemberAdded("u-host", "10:00", string(payloadJSON))
	if l == nil || !l.System {
		t.Fatal("a valid announcement from the host must produce a system line")
	}
	found := false
	for _, m := range r.MembersSnapshot() {
		if m.Username == "dave" {
			found = true
		}
	}
	if !found {
		t.Error("dave should have been added to the members")
	}

	// Applying the same announcement again (redelivery) is idempotent: no new
	// line.
	if l2 := r.applyGroupMemberAdded("u-host", "10:00", string(payloadJSON)); l2 != nil {
		t.Error("an announcement already applied must not produce a second line")
	}
}

func TestApplyPongAggregatesStats(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.pingPending = map[uint64]bool{1: true, 2: true}
	r.pingTotal = 2

	var updates []string
	r.OnPingUpdate = func(text string) { updates = append(updates, text) }

	r.applyPong(1, time.Now().UnixNano())
	if len(updates) != 1 {
		t.Fatalf("want 1 update after the first pong, got %d", len(updates))
	}

	r.applyPong(2, time.Now().UnixNano())
	if len(updates) != 2 {
		t.Fatalf("want 2 updates after the second pong, got %d", len(updates))
	}
	if len(r.pingRTTs) != 0 {
		t.Error("RTT statistics must reset after the last expected pong")
	}
	if len(r.pingPending) != 0 {
		t.Error("pingPending must drain as pongs arrive")
	}
}

func TestApplyPongIgnoresUnknownSeq(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.pingPending = map[uint64]bool{1: true}
	r.pingTotal = 1

	called := false
	r.OnPingUpdate = func(string) { called = true }

	r.applyPong(999, 0) // seq never expected: e.g. from a previous /grp-ping already over
	if called {
		t.Error("a pong with an unknown seq must not call OnPingUpdate")
	}
}

// TestDrainMsgBufferAfterKeyArrives covers messages that overtook their
// own sender_key: buffered while the keyID is unknown, they are shown,
// in order, by drainMsgBuffer as soon as the key is registered, same as
// the desktop test of the same name.
func TestDrainMsgBufferAfterKeyArrives(t *testing.T) {
	r := newTestRoomState(t, "alice")
	senderKey := make([]byte, 32)
	rand.Read(senderKey)
	chain0 := shared.InitChainKey(senderKey)
	keyID := "keyid-late-key"

	chain := chain0
	for i, text := range []string{"first", "second"} {
		enc, err := client.EncryptTestSealedFrame(chain, uint64(i), "bob", text)
		if err != nil {
			t.Fatal(err)
		}
		ev := r.Dispatch(map[string]any{"type": "message", "data": map[string]any{"kid": keyID, "text": enc, "idx": float64(i)}})
		if len(ev.Lines) != 0 {
			t.Fatalf("idx%d shown before its key arrived", i)
		}
		_, chain = shared.DeriveChainStep(chain)
	}

	r.Cli.SeedPeerChainForTest(keyID, chain0, 0)
	lines := r.drainMsgBuffer()
	if len(lines) != 2 || lines[0].Text != "first" || lines[1].Text != "second" {
		t.Fatalf("after the key: want [first second], got %d lines", len(lines))
	}
}

// TestDispatchSenderKeyAcksMsgID: a sender_key delivered over the
// reliable channel (with a msg_id) is confirmed with a msg_ack to its
// sender once registered, so the sender stops retransmitting it.
func TestDispatchSenderKeyAcksMsgID(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	conn, frames := newCapturingWSConn(t)
	cli.Conn = conn
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice"}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := cli.SessionKeysForTest(dk)
	key := make([]byte, 32)
	rand.Read(key)
	payload, err := shared.HybridECIESEncrypt(pub, dk.EncapsulationKey(), key)
	if err != nil {
		t.Fatal(err)
	}

	r.Dispatch(map[string]any{
		"type":         "sender_key",
		"from_user_id": "u-bob",
		"payload":      payload,
		"msg_id":       "77",
	})
	for {
		select {
		case f := <-frames:
			if f["type"] != "msg_ack" {
				continue
			}
			if f["to_user_id"] != "u-bob" || f["msg_id"] != "77" {
				t.Fatalf("msg_ack = %v, want to_user_id u-bob, msg_id 77", f)
			}
			return
		case <-time.After(2 * time.Second):
			t.Fatal("no msg_ack for the received sender_key")
		}
	}
}

// TestDispatchUserLeftShowsTheReason: the room line tells a voluntary
// exit from a lost connection and from a saturated delivery queue, as
// the desktop TUI.
func TestDispatchUserLeftShowsTheReason(t *testing.T) {
	for reason, key := range map[string]string{
		"left":       "android.room_tab_user_left",
		"lost":       "android.room_tab_user_left_lost",
		"overloaded": "android.room_tab_user_left_overloaded",
	} {
		r := newTestRoomState(t, "alice")
		r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
		ev := r.Dispatch(map[string]any{"type": "user_left", "user_id": "u-bob", "reason": reason})
		if ev.Line == nil || ev.Line.Text != i18n.T(key, r.MemberName(testKey("bob"))) {
			t.Errorf("reason %s: line %+v, want %s", reason, ev.Line, key)
		}
	}
}

// TestDispatchSenderKeyDropsRetiredBuffer: a newer sender_key of the same
// member drops the messages buffered under its previous keyID, no longer
// decryptable once that chain is deleted.
func TestDispatchSenderKeyDropsRetiredBuffer(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	conn, _ := newCapturingWSConn(t)
	cli.Conn = conn
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice"}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := cli.SessionKeysForTest(dk)
	var ids []string
	for i := 0; i < 2; i++ {
		key := make([]byte, 32)
		rand.Read(key)
		payload, err := shared.HybridECIESEncrypt(pub, dk.EncapsulationKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, shared.DeriveKeyID(key))
		r.Dispatch(map[string]any{"type": "sender_key", "from_user_id": "u-bob", "payload": payload})
		if i == 0 {
			bufferMsg(r, ids[0], 5, map[string]any{"kid": ids[0]})
		}
	}
	if _, kept := r.msgBuffer[ids[0]]; kept {
		t.Fatal("buffer of the retired keyID kept")
	}
}
