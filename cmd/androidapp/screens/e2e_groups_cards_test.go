//go:build neutrino_agent && !race

package screens

import (
	"bytes"
	"fmt"
	"regexp"
	"testing"
	"time"

	"neutrino/androidapp/chat"
	"neutrino/internal/i18n"
)

// androidInvites selects names on the Contacts page and invites them; each
// desktop accepts. Returns the room as Android registered it.
func androidInvites(t *testing.T, alice *uiHarness, guests []*desktopAgent) *chat.RoomState {
	t.Helper()
	alice.ui(func() {
		alice.st.NavigateTab("contacts")
		alice.st.Nav.Replace(func() fyneObj { return BuildContacts(alice.app, alice.st) })
	})
	settle()
	users := []string{"alice"}
	for _, d := range guests {
		tapContactCheck(alice, d.name)
		users = append(users, d.name)
	}
	alice.tap(fmt.Sprintf(i18n.T("android.invite_selected_n"), len(guests)))
	var room string
	for _, d := range guests {
		sub := d.waitScreen(`alice invites you to group (\w+)`, e2eLong)
		room = sub[1]
		d.answer("Accept")
	}
	for _, d := range guests {
		d.waitUsers(room, users, e2eLong)
	}
	rs := alice.st.RoomByGroupID(room)
	if rs == nil {
		t.Fatalf("android: hosted room %s not registered", room)
	}
	return rs
}

// desktopInvites has host invite guest, accepted by guest; returns the
// room once both list each other.
func desktopInvites(host, guest *desktopAgent) string {
	host.t.Helper()
	host.send("/grp-invite " + guest.name)
	sub := guest.waitScreen(regexp.QuoteMeta(host.name)+` invites you to group (\w+)`, e2eLong)
	guest.answer("Accept")
	room := sub[1]
	for _, d := range []*desktopAgent{host, guest} {
		d.waitUsers(room, []string{host.name, guest.name}, e2eLong)
	}
	return room
}

// TestE2EAndroidHostsRoomForTwoDesktops: Android invites two desktop
// contacts at once (one invite knock per member, on the same group), both
// join, and messages cross with valid signatures in both directions.
func TestE2EAndroidHostsRoomForTwoDesktops(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	carol := r.startDesktop("carol")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	pairAndroidDesktop(t, alice, carol)
	rs := androidInvites(t, alice, []*desktopAgent{bob, carol})
	room := rs.GroupID

	fromBob, fromCarol := bob.lineCount(room), carol.lineCount(room)
	alice.ui(func() {
		alice.st.NavigateTab(room)
		alice.st.Nav.Replace(func() fyneObj { return BuildRoomTab(alice.app, alice.st, rs) })
	})
	settle()
	alice.set(i18n.T("android.room_tab_input_placeholder"), "hello both")
	alice.tap(i18n.T("android.room_tab_send"))
	bob.waitSigned(room, `^alice: hello both$`, fromBob)
	carol.waitSigned(room, `^alice: hello both$`, fromCarol)

	for _, d := range []*desktopAgent{bob, carol} {
		d.focus(room)
		d.send("hi alice from " + d.name)
		androidWaitValid(alice, rs, d.name, "hi alice from "+d.name)
	}
}

// TestE2EAndroidRecallsSavedGroup: Android saves the room it hosts as a
// group, the room closes on both sides, and the group recalled from the
// Groups page reopens it with the desktop: same group id, valid
// signatures both ways.
func TestE2EAndroidRecallsSavedGroup(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	first := androidInvites(t, alice, []*desktopAgent{bob})
	room := first.GroupID

	alice.ui(func() { saveRoomAsGroup(alice.st, first) })
	alice.set(i18n.T("android.save_group_placeholder"), "team")
	alice.tap(i18n.T("android.ok"))
	alice.waitText(fmt.Sprintf(i18n.T("android.group_saved_msg"), "team"))
	alice.tap("<")

	alice.ui(func() { closeRoom(alice.st, first) })
	exitRoom(bob, room)

	alice.ui(func() {
		alice.st.NavigateTab("groups")
		alice.st.Nav.Replace(func() fyneObj { return BuildGroups(alice.app, alice.st) })
	})
	settle()
	alice.tap("team")
	alice.tap(i18n.T("android.recall"))
	sub := bob.waitScreen(`alice invites you to group (\w+)`, e2eLong)
	if sub[1] != room {
		t.Errorf("recalled group id %s, want the saved %s", sub[1], room)
	}
	bob.answer("Accept")
	bob.waitUsers(room, []string{"alice", "bob"}, e2eLong)
	var rs *chat.RoomState
	deadline := time.Now().Add(e2eShort)
	for rs = alice.st.RoomByGroupID(room); rs == nil || rs == first; rs = alice.st.RoomByGroupID(room) {
		if time.Now().After(deadline) {
			t.Fatalf("android: recalled room %s not registered", room)
		}
		time.Sleep(100 * time.Millisecond)
	}

	bob.focus(room)
	bob.send("back in team")
	androidWaitValid(alice, rs, "bob", "back in team")

	from := bob.lineCount(room)
	alice.ui(func() {
		alice.st.NavigateTab(room)
		alice.st.Nav.Replace(func() fyneObj { return BuildRoomTab(alice.app, alice.st, rs) })
	})
	settle()
	alice.set(i18n.T("android.room_tab_input_placeholder"), "team recalled")
	alice.tap(i18n.T("android.room_tab_send"))
	bob.waitSigned(room, `^alice: team recalled$`, from)
}

// TestE2EAndroidReceivesContactCard: bob, contact of both, sends carol's
// card to Android and Android's card to carol; both save it, introduced
// by bob, become ready contacts of each other and talk in a room Android
// hosts, with valid signatures.
func TestE2EAndroidReceivesContactCard(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	carol := r.startDesktop("carol")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	pairDesktops(bob, carol)
	_, carolPub, _, _, _, err := parsePeerURI(carol.uri())
	if err != nil {
		t.Fatal(err)
	}

	// bob → Android: carol's card, in a room bob hosts.
	ab := desktopHostsRoom(t, alice, bob)
	bob.focus(ab.GroupID)
	bob.send("/grp-contact-send carol")
	bob.waitScreen(`Offband contact info for carol`, e2eShort)
	bob.do(map[string]any{"cmd": "type", "text": "phone 555-0100"}, nil)
	bob.key("enter")
	bob.waitScreen(`sending speed`, e2eShort)
	bob.key("enter")

	alice.waitButton(i18n.T("android.accept"))
	alice.tap(i18n.T("android.accept"))
	alice.waitText(fmt.Sprintf(i18n.T("tui.contact_card_offband_hint"), "phone 555-0100"))
	alice.tap(i18n.T("android.accept"))
	c, ok := alice.st.KS.GetContactByPub(carolPub)
	if !ok {
		t.Fatalf("android: carol not saved from the card; console %q", alice.st.ConsoleLines())
	}
	if c.IntroducedBy != "bob" {
		t.Errorf("android: carol introduced_by = %q, want bob", c.IntroducedBy)
	}

	// bob → carol: Android's card, in a room bob hosts.
	bc := desktopInvites(bob, carol)
	bob.focus(bc)
	bob.send("/grp-contact-send alice")
	bob.waitScreen(`Offband contact info for alice`, e2eShort)
	bob.do(map[string]any{"cmd": "type", "text": "phone 555-0101"}, nil)
	bob.key("enter")
	bob.waitScreen(`sending speed`, e2eShort)
	bob.key("enter")
	carol.waitScreen(`(?s)INCOMING FILE.*from:\s+bob`, e2eLong)
	carol.answer("Accept")
	carol.wait("*", `bob wants to send you the contact alice`, 0, e2eLong)
	carol.focus(bc)
	consoleFrom := carol.lineCount("Console")
	carol.send("/cnt-save")
	carol.waitScreen(`Local name \[default: alice\]`, e2eShort)
	carol.key("enter")
	carol.wait("Console", `contact added: alice`, consoleFrom, e2eShort)

	androidWaitReady(alice, carolPub)
	carol.waitReady("alice")

	rs := androidInvites(t, alice, []*desktopAgent{carol})
	carol.focus(rs.GroupID)
	carol.send("hi alice, bob introduced us")
	androidWaitValid(alice, rs, "carol", "hi alice, bob introduced us")
	from := carol.lineCount(rs.GroupID)
	alice.set(i18n.T("android.room_tab_input_placeholder"), "hi carol")
	alice.tap(i18n.T("android.room_tab_send"))
	carol.waitSigned(rs.GroupID, `^alice: hi carol$`, from)
	if !bytes.Equal(c.IdentityPub, carolPub) {
		t.Fatal("android: saved card key differs from carol's")
	}
}
