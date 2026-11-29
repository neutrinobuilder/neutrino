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

// newCapturingWSConn is like newTestWSConn (tui_test.go) but also returns
// a channel the test server publishes every received JSON frame on,
// needed here to verify WHO receives a file_offer, not just that the
// send does not fail.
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

// testMemberDevice gives the member behind uid in cli (registered as
// name, identity testPub(name)) a device, as the host would show it, and
// returns that device's key.
func testMemberDevice(t *testing.T, cli *client.Client, uid, name string) *keymodel.DeviceKey {
	t.Helper()
	seed := make([]byte, 32)
	copy(seed, name)
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub(name)}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !cli.RegisterMember(uid, encoded) {
		t.Fatalf("%s: member refused", name)
	}
	return dev
}

// acceptMembers is a DeviceAuth that accepts every member's device as
// the host showed it.
func acceptMembers() client.DeviceAuth {
	return client.DeviceAuth{VerifyMember: func([]byte, keymodel.Member) bool { return true }}
}

// newFileAnnounceTestModel builds a minimal model whose active tab is a
// room "g1" with member bob (uid-bob), without a real connection.
func newFileAnnounceTestModel(t *testing.T) (*model, *roomTab) {
	t.Helper()
	cli := client.New("127.0.0.1", 0, "alice", "g1", false, acceptMembers())
	cli.RegisterUser("uid-bob", "bob", testPub("bob"))
	tab := &roomTab{groupID: "g1", cli: cli, ctx: context.Background()}
	m := &model{
		tabs:                     []*roomTab{tab},
		active:                   0,
		consoleIdx:               1,
		myUsername:               "alice",
		myIdentityPub:            testPub("alice"),
		fileTransferOfferTimeout: time.Minute,
	}
	return m, tab
}

func announceRaw(dev *keymodel.DeviceKey, room, transferID string, hash []byte, sigTS string) map[string]any {
	return map[string]any{
		"type":         "file_announce",
		"from_user_id": "uid-bob",
		"transfer_id":  transferID,
		"hash":         base64.StdEncoding.EncodeToString(hash),
		"sig":          keymodel.EncodeSig(dev.Sign(keymodel.FileAnnounceMsg(room, transferID, hash, sigTS))),
		"sig_ts":       sigTS,
	}
}

// TestFileAnnounceSignedByMemberDevice: an announcement signed by the
// sender's device is accepted at once (its hash recorded for the
// file_offer), one signed by another device, or for another room, is
// dropped, never held.
func TestFileAnnounceSignedByMemberDevice(t *testing.T) {
	m, tab := newFileAnnounceTestModel(t)
	dev := testMemberDevice(t, tab.cli, "uid-bob", "bob")
	hash := []byte("0123456789abcdef0123456789abcdef")
	m.handleRoomMsg(0, announceRaw(dev, "g1", "t1", hash, "ts"))
	if string(m.verifiedFileHashes["t1"]) != string(hash) {
		t.Fatal("valid announcement not accepted")
	}
	other, _ := keymodel.GenerateDeviceKey()
	m.handleRoomMsg(0, announceRaw(other, "g1", "t2", hash, "ts"))
	m.handleRoomMsg(0, announceRaw(dev, "g2", "t3", hash, "ts"))
	for _, tid := range []string{"t2", "t3"} {
		if _, ok := m.verifiedFileHashes[tid]; ok {
			t.Fatalf("%s: announcement with a foreign signature accepted", tid)
		}
		if _, ok := m.pendingFileAnnounces[tid]; ok {
			t.Fatalf("%s: announcement with a foreign signature held", tid)
		}
	}
}

// TestFileAnnounceHeldUntilMemberDevice: an announcement arriving before
// the sender's credentials is held, and accepted when they arrive (the
// "member" frame); one past its deadline is dropped instead.
func TestFileAnnounceHeldUntilMemberDevice(t *testing.T) {
	m, _ := newFileAnnounceTestModel(t)
	dev, _ := keymodel.GenerateDeviceKey()
	hash := []byte("0123456789abcdef0123456789abcdef")
	m.handleRoomMsg(0, announceRaw(dev, "g1", "t1", hash, "ts"))
	if _, ok := m.pendingFileAnnounces["t1"]; !ok {
		t.Fatal("announcement from a member whose device is unknown not held")
	}
	m.handleRoomMsg(0, announceRaw(dev, "g1", "t2", hash, "ts"))
	m.pendingFileAnnounces["t2"].deadline = time.Now().Add(-time.Second)

	seed := make([]byte, 32)
	copy(seed, "bob")
	root, _ := keymodel.RootFromSeed(seed)
	encoded, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()
	m.handleRoomMsg(0, map[string]any{"type": "member", "user_id": "uid-bob", "member": encoded})
	if string(m.verifiedFileHashes["t1"]) != string(hash) {
		t.Fatal("held announcement not accepted once the device arrived")
	}
	if _, ok := m.verifiedFileHashes["t2"]; ok {
		t.Fatal("announcement past its deadline accepted")
	}
	if len(m.pendingFileAnnounces) != 0 {
		t.Fatalf("announcements still held: %d", len(m.pendingFileAnnounces))
	}
}

// TestFileOfferMetaSealedToDevice: a file's name, size and key, sealed to
// the recipient's device (Client.SealForMember), are opened only by that
// device (decryptFileOfferMeta).
func TestFileOfferMetaSealedToDevice(t *testing.T) {
	_, tab := newFileAnnounceTestModel(t)
	dev := testMemberDevice(t, tab.cli, "uid-bob", "bob")
	sealed, err := tab.cli.SealForMember("uid-bob", []byte(`{"file_name":"a.txt","file_size":3,"file_key":"AAEC","chunk_count":1}`))
	if err != nil {
		t.Fatal(err)
	}
	bob := client.New("127.0.0.1", 0, "bob", "g1", false, client.DeviceAuth{Open: dev.Open})
	got, _ := decryptFileOfferMeta(bob, "t1", sealed)().(fileOfferMetaDecryptedMsg)
	if got.err != nil || got.fileName != "a.txt" || got.chunkCount != 1 {
		t.Fatalf("meta not opened by the recipient's device: %+v", got)
	}
	other, _ := keymodel.GenerateDeviceKey()
	carol := client.New("127.0.0.1", 0, "carol", "g1", false, client.DeviceAuth{Open: other.Open})
	if got, _ := decryptFileOfferMeta(carol, "t1", sealed)().(fileOfferMetaDecryptedMsg); got.err == nil {
		t.Fatal("meta opened by another device")
	}
}

// TestFileAnnounceAckSendsOfferOnlyToThatRecipient verifies the core of the
// sender-side design: the real file_offer (name/size/file key) goes ONLY to
// the recipient that has already confirmed the announce signature, never
// to a second recipient that has not answered yet, even if its meta_blob
// was already ready.
func TestFileAnnounceAckSendsOfferOnlyToThatRecipient(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	conn, frames := newCapturingWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid-bob", "bob", testPub("bob"))
	cli.RegisterUser("uid-carol", "carol", testPub("carol"))

	tab := &roomTab{groupID: "g1", cli: cli, ctx: context.Background()}
	m := &model{tabs: []*roomTab{tab}, active: 0, consoleIdx: 1}
	m.outgoingTransfers = map[string]*outgoingFileTransfer{
		"t1": {
			transferID: "t1",
			tabIdx:     0,
			fileName:   "secret.txt",
			pending:    map[shared.HexKey]bool{"bob": true, "carol": true},
			envelopes: map[string]shared.FileOfferEnvelope{
				"uid-bob":   {MetaBlob: "meta-for-bob"},
				"uid-carol": {MetaBlob: "meta-for-carol"},
			},
		},
	}

	raw := map[string]any{"type": "file_announce_ack", "from_user_id": "uid-bob", "transfer_id": "t1"}
	cmds := m.handleRoomMsg(0, raw)
	for _, cmd := range cmds {
		if cmd != nil {
			cmd()
		}
	}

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
