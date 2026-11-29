package screens

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/config"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

func TestRoomMemberInfoLinesForSelf(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	lines := roomMemberInfoLines(st, room, shared.MemberInfo{Username: "alice", IdentityPub: st.KS.IdentityPubKey()})
	if len(lines) == 0 || !strings.Contains(lines[0], "alice") {
		t.Fatalf("self: %q, want a header naming alice", lines)
	}
}

func TestRoomMemberInfoLinesForKnownContactWithDevice(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", LocalName: "Bobby", IdentityPub: bobPub})
	room.Cli.RegisterUser("u-bob", "bob", bobPub)
	if !room.Cli.RegisterMember("u-bob", testMember(t, bobPub)) {
		t.Fatal("bob refused")
	}

	lines := roomMemberInfoLines(st, room, shared.MemberInfo{Username: "bob", IdentityPub: bobPub})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "Bobby") {
		t.Error("want the local name in the header")
	}
	if !strings.Contains(joined, "dev:") {
		t.Error("with the member's device recognized, want a 'dev:' line")
	}
	if !strings.Contains(joined, "Local Name") && !strings.Contains(joined, "local name") && !strings.Contains(strings.ToLower(joined), "bobby") {
		// Loose check, independent of the exact translation: the local name
		// appears somewhere in the text.
		t.Error("want a reference to the local name in the text")
	}
}

func TestRoomMemberInfoLinesForUnknownMember(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	dave := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	lines := roomMemberInfoLines(st, room, shared.MemberInfo{Username: "dave", IdentityPub: dave})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "dave") {
		t.Error("an unknown member must still show its username")
	}
	if strings.Contains(joined, "dev:") {
		t.Error("without a recognized device, no 'dev:' line must appear")
	}
}

func TestEligibleFileRecipientsAndComplement(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	room.AddMember(shared.MemberInfo{Username: "alice", IdentityPub: testPub("alice")})
	room.AddMember(shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")})
	room.AddMember(shared.MemberInfo{Username: "carol", IdentityPub: testPub("carol")})
	// OnlineSnapshot reflects who is CONNECTED now, not only known members: in
	// production Dispatch fills it on an "init"/"user_joined" frame; the test
	// takes the same path instead of touching a private field of package chat.
	room.Dispatch(map[string]any{
		"type": "init",
		"users": []any{
			map[string]any{"user_id": "u-alice", "username": "alice", "session_pub": "", "identity_pub": base64.StdEncoding.EncodeToString(testPub("alice"))},
			map[string]any{"user_id": "u-bob", "username": "bob", "session_pub": "", "identity_pub": base64.StdEncoding.EncodeToString(testPub("bob"))},
			map[string]any{"user_id": "u-carol", "username": "carol", "session_pub": "", "identity_pub": base64.StdEncoding.EncodeToString(testPub("carol"))},
		},
	})

	room.Dispatch(map[string]any{"type": "member", "user_id": "u-bob", "member": testMember(t, testPub("bob"))})
	st.KS.AddContact(keystore.Contact{Username: "carol", IdentityPub: testPub("carol"), LocalName: "Carolina"})

	eligible := eligibleFileRecipients(st, room)
	if len(eligible) != 1 || eligible[0] != testKey("bob") {
		t.Errorf("eligibleFileRecipients = %v, want only bob's key", eligible)
	}

	missing := namesWithoutDevice(st, room)
	if len(missing) != 1 || missing[0] != "Carolina" {
		t.Errorf("namesWithoutDevice = %v, want [Carolina] (carol's local name)", missing)
	}
}

// TestRoomMemberInfoLinesWithoutURI: no member's lines carry the identity
// uri, which would fill the screen.
func TestRoomMemberInfoLinesWithoutURI(t *testing.T) {
	st := newTestState(t, "alice")
	room := newTestRoomState(t, "alice")
	for _, mb := range []shared.MemberInfo{
		{Username: "alice", IdentityPub: st.KS.IdentityPubKey()},
		{Username: "dave", IdentityPub: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))},
	} {
		for _, l := range roomMemberInfoLines(st, room, mb) {
			if strings.Contains(l, "nu://") {
				t.Errorf("%s: uri in the member info: %q", mb.Username, l)
			}
		}
	}
}

// TestRoomMessageTwoRows: a message shows its header (time, name, tags,
// #N) on one row and its text on the row right below it.
func TestRoomMessageTwoRows(t *testing.T) {
	h := newUIHarness(t)
	room := newTestRoomState(t, "alice")
	room.AppendLine(&chat.Line{Username: "alice", Own: true, SigStatus: chat.SigOwn, Timestamp: "12:00", Text: "hello world", MsgID: 1, GSeq: 7})
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildRoomTab(a, st, room) })
	settle()
	pos := map[string]fyne.Position{}
	var height float32
	h.ui(func() {
		drv := fyne.CurrentApp().Driver()
		for _, o := range h.objectsOnUI() {
			if rt, ok := o.(*widget.RichText); ok {
				txt := rt.String()
				for _, want := range []string{"12:00 alice", "#7", "hello world"} {
					if txt == want {
						pos[want] = drv.AbsolutePositionForObject(rt)
						if want == "12:00 alice" {
							height = rt.MinSize().Height
						}
					}
				}
			}
		}
	})
	for _, k := range []string{"12:00 alice", "#7", "hello world"} {
		if _, ok := pos[k]; !ok {
			t.Fatalf("%q not shown (%v)", k, pos)
		}
	}
	if pos["#7"].Y != pos["12:00 alice"].Y {
		t.Errorf("#N on another row than the name: %v vs %v", pos["#7"], pos["12:00 alice"])
	}
	if d := pos["hello world"].Y - pos["12:00 alice"].Y; d <= 0 || d > height*1.5 {
		t.Errorf("text %v below the header, want one row (%v)", d, height)
	}
}

// TestRoomPageDropsOldLines: the room page shows at most room_max_lines
// lines, dropping the oldest as the room does.
func TestRoomPageDropsOldLines(t *testing.T) {
	h := newSessionHarness(t)
	room := newTestRoomState(t, "alice")
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildRoomTab(a, st, room) })
	cfg := config.Default()
	cfg.RoomMaxLines = 3
	chat.SetFileTransferConfig(cfg)
	t.Cleanup(func() { chat.SetFileTransferConfig(config.Default()) })
	for i := range 6 {
		room.AppendLine(&chat.Line{System: true, Timestamp: "12:00", Text: fmt.Sprintf("riga-%d", i)})
	}
	settle()
	shown := map[string]bool{}
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if rt, ok := o.(*widget.RichText); ok {
				shown[rt.String()] = true
			}
		}
	})
	for i := range 6 {
		want := i >= 3
		if got := shown[fmt.Sprintf("12:00 • riga-%d", i)]; got != want {
			t.Errorf("riga-%d shown: %v, want %v", i, got, want)
		}
	}
}
