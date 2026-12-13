package screens

import (
	"strings"
	"testing"
	"time"

	"neutrino/androidapp/chat"
	"neutrino/internal/keystore"
)

func TestContactLineLabelBasic(t *testing.T) {
	c := keystore.Contact{Username: "bob"}
	label := contactLineLabel(c)
	// LocalName not set: never a silent fallback to Username as the name, the
	// same "…" placeholder as renderContactLine/renderInvitePicker (tui.go).
	if !strings.Contains(label, "\"…\"") || !strings.Contains(label, "(bob)") {
		t.Errorf("contactLineLabel = %q, want the \"…\" placeholder and the username in parentheses", label)
	}
	if !strings.Contains(label, "--:--") {
		t.Error("without LastSeenAt/LastAckAt, want the \"--:--\" placeholder")
	}
	if strings.Contains(label, "✓") {
		t.Error("an unverified contact must not have the check mark")
	}
	if !strings.Contains(label, "[        ]") {
		t.Errorf("with no known identity root, want an empty fingerprint tag, got %q", label)
	}
}

func TestContactLineLabelVerifiedAndRootTag(t *testing.T) {
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	root, err := bob.OpenRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	rootPub := root.Public()
	c := keystore.Contact{
		Username:  "bob",
		LocalName: "Bobby",
		Verified:  true,
		ModelRoot: &rootPub,
	}
	label := contactLineLabel(c)
	if !strings.Contains(label, "✓") {
		t.Error("a verified contact must show the check mark")
	}
	if !strings.Contains(label, "["+c.RootTag()+"]") || c.RootTag() == "" {
		t.Errorf("want the identity root fingerprint in the label, got %q", label)
	}
	if !strings.Contains(label, "\"Bobby\"") {
		t.Error("must use the local name, not the raw username")
	}
}

func TestContactLineLabelPrefersMostRecentTimestamp(t *testing.T) {
	older := time.Now().Add(-time.Hour)
	newer := time.Now()
	c := keystore.Contact{Username: "bob", LastSeenAt: older, LastAckAt: newer}
	label := contactLineLabel(c)
	if strings.Contains(label, "--:--") {
		t.Error("with a valid timestamp, the placeholder must not remain")
	}
}

func TestContactDotTextReflectsLiveStatus(t *testing.T) {
	st := newTestState(t, "alice")
	bobPub := []byte("bob-identity-pub-32-bytes-long!")
	seenText, ackText := contactDotText(st, bobPub, "bob")
	if seenText == "" || ackText == "" {
		t.Fatal("contactDotText must never return empty strings")
	}

	st.SetContactOnline(bobPub, true)
	onlineSeenText, _ := contactDotText(st, bobPub, "bob")
	if onlineSeenText == seenText {
		t.Error("the 'online' state must give a text different from 'never probed'")
	}
}

// TestLeaveRoomsHostedBy: deleting a contact leaves the rooms it hosts,
// never the rooms of other hosts nor the ones this device hosts.
func TestLeaveRoomsHostedBy(t *testing.T) {
	st := newTestState(t, "alice")
	hostedByBob := newTestRoomState(t, "alice")
	hostedByBob.GroupID, hostedByBob.HostKey = "g-bob", testKey("bob")
	hostedByCarol := newTestRoomState(t, "alice")
	hostedByCarol.GroupID, hostedByCarol.HostKey = "g-carol", testKey("carol")
	mine := newTestRoomState(t, "alice")
	mine.GroupID, mine.HostKey = "g-alice", testKey("alice")
	for _, r := range []*chat.RoomState{hostedByBob, hostedByCarol, mine} {
		st.RegisterRoom(r)
	}

	left := leaveRoomsHostedBy(st, testPub("bob"))
	if len(left) != 1 || left[0] != "g-bob" {
		t.Fatalf("left = %v, want [g-bob]", left)
	}
	open := map[string]bool{}
	for _, r := range st.OpenRooms() {
		open[r.GroupID] = true
	}
	if open["g-bob"] || !open["g-carol"] || !open["g-alice"] {
		t.Fatalf("open rooms after the deletion: %v", open)
	}
	if left := leaveRoomsHostedBy(st, testPub("alice")); len(left) != 0 {
		t.Fatalf("own rooms must never be left: %v", left)
	}
}
