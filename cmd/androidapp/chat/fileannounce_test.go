package chat

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// newCapturingWSConn is like newTestWSConn (dispatch_test.go) but also
// returns a channel where the test server publishes every JSON frame it
// receives, to check WHO gets a file_offer, not only that the send does
// not fail. Mirror of internal/client/tui/fileannounce_test.go.
func newCapturingWSConn(t *testing.T) (*websocket.Conn, <-chan map[string]any) {
	t.Helper()
	frames := make(chan map[string]any, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		for {
			var v map[string]any
			if err := wsjson.Read(r.Context(), conn, &v); err != nil {
				return
			}
			select {
			case frames <- v:
			default:
			}
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return conn, frames
}

// newFileAnnounceRoom builds a minimal RoomState in room g1 with member
// bob (uid-bob), and the device key bob signs with; withDevice gives bob
// that device as the host would show it. Mirror of newFileAnnounceTestModel
// (internal/client/tui/fileannounce_test.go).
func newFileAnnounceRoom(t *testing.T, withDevice bool) (*RoomState, *keymodel.DeviceKey, string) {
	t.Helper()
	cli := client.New("127.0.0.1", 0, "alice", "g1", false, client.DeviceAuth{VerifyMember: func([]byte, keymodel.Member) bool { return true }})
	cli.Conn = newTestWSConn(t)
	cli.RegisterUser("uid-bob", "bob", testPub("bob"))
	seed := make([]byte, 32)
	seed[0] = 5
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := keymodel.GenerateDeviceKey()
	member, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()
	if withDevice && !cli.RegisterMember("uid-bob", member) {
		t.Fatal("member refused")
	}
	return &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice", MyKey: testKey("alice")}, dev, member
}

func announceRaw(dev *keymodel.DeviceKey, room, transferID string, hash []byte) map[string]any {
	return map[string]any{
		"type":         "file_announce",
		"from_user_id": "uid-bob",
		"transfer_id":  transferID,
		"hash":         base64.StdEncoding.EncodeToString(hash),
		"sig":          keymodel.EncodeSig(dev.Sign(keymodel.FileAnnounceMsg(room, transferID, hash, "ts"))),
		"sig_ts":       "ts",
	}
}

// TestHandleFileAnnounceSignedByMemberDevice: an announcement signed by the
// sender's device is accepted at once; one signed by another device, or
// for another room, is dropped, never held.
func TestHandleFileAnnounceSignedByMemberDevice(t *testing.T) {
	r, dev, _ := newFileAnnounceRoom(t, true)
	hash := []byte("0123456789abcdef0123456789abcdef")
	r.handleFileAnnounce(announceRaw(dev, "g1", "t1", hash))
	if got, ok := r.takeVerifiedFileHash("t1"); !ok || string(got) != string(hash) {
		t.Fatal("valid announcement not accepted")
	}
	other, _ := keymodel.GenerateDeviceKey()
	r.handleFileAnnounce(announceRaw(other, "g1", "t2", hash))
	r.handleFileAnnounce(announceRaw(dev, "g2", "t3", hash))
	for _, tid := range []string{"t2", "t3"} {
		if _, ok := r.takeVerifiedFileHash(tid); ok {
			t.Fatalf("%s: foreign signature accepted", tid)
		}
		if _, ok := r.pendingFileAnnounces[tid]; ok {
			t.Fatalf("%s: foreign signature held", tid)
		}
	}
}

// TestFileAnnounceHeldUntilMemberDevice: an announcement arriving before
// the sender's credentials is held and accepted when the "member" frame
// arrives; one past its deadline is dropped.
func TestFileAnnounceHeldUntilMemberDevice(t *testing.T) {
	r, dev, member := newFileAnnounceRoom(t, false)
	hash := []byte("0123456789abcdef0123456789abcdef")
	r.handleFileAnnounce(announceRaw(dev, "g1", "t1", hash))
	r.handleFileAnnounce(announceRaw(dev, "g1", "t2", hash))
	if len(r.pendingFileAnnounces) != 2 {
		t.Fatalf("announcements held: %d, want 2", len(r.pendingFileAnnounces))
	}
	r.pendingFileAnnounces["t2"].Deadline = time.Now().Add(-time.Second)
	r.Dispatch(map[string]any{"type": "member", "user_id": "uid-bob", "member": member})
	if got, ok := r.takeVerifiedFileHash("t1"); !ok || string(got) != string(hash) {
		t.Fatal("held announcement not accepted once the device arrived")
	}
	if _, ok := r.takeVerifiedFileHash("t2"); ok {
		t.Fatal("announcement past its deadline accepted")
	}
	if len(r.pendingFileAnnounces) != 0 {
		t.Fatalf("announcements still held: %d", len(r.pendingFileAnnounces))
	}
}

// TestFileAnnounceAckSendsOfferOnlyToThatRecipient: the real file_offer
// (file name, size and key) goes ONLY to the recipient that has already
// confirmed the announcement's signature, never to a second recipient that
// has not answered yet, even if its meta_blob was ready.
func TestFileAnnounceAckSendsOfferOnlyToThatRecipient(t *testing.T) {
	r := newTestRoomState(t, "alice")
	conn, frames := newCapturingWSConn(t)
	r.Cli.Conn = conn
	r.Cli.RegisterUser("uid-bob", "bob", testPub("bob"))
	r.Cli.RegisterUser("uid-carol", "carol", testPub("carol"))

	r.setOutgoingTransfer("t1", &OutgoingTransfer{
		TransferID: "t1",
		FileName:   "secret.txt",
		Pending:    map[shared.HexKey]bool{"bob": true, "carol": true},
		Envelopes: map[string]shared.FileOfferEnvelope{
			"uid-bob":   {MetaBlob: "meta-for-bob"},
			"uid-carol": {MetaBlob: "meta-for-carol"},
		},
	})

	r.handleFileAnnounceAck(context.Background(), "t1", "uid-bob")

	select {
	case frame := <-frames:
		if frame["type"] != "file_offer" {
			t.Fatalf("expected a file_offer frame, got %v", frame["type"])
		}
		ids, _ := frame["to_user_ids"].([]any)
		if len(ids) != 1 || ids[0] != "uid-bob" {
			t.Fatalf("expected file_offer to only uid-bob, got %v", ids)
		}
		envs, _ := frame["envelopes"].(map[string]any)
		if len(envs) != 1 {
			t.Fatalf("expected exactly one envelope in the offer, got %d", len(envs))
		}
		if _, ok := envs["uid-carol"]; ok {
			t.Fatal("carol's envelope must never be sent before HER OWN announce_ack")
		}
		if _, ok := envs["uid-bob"]; !ok {
			t.Fatal("expected bob's envelope in the offer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no file_offer frame captured")
	}
}
