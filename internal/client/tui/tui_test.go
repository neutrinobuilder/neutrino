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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// cmdMsgText runs a non-nil tea.Cmd and extracts the text of a localDisplayMsg,
// shared helper for every test on commands that return a synchronous message.
func cmdMsgText(t *testing.T, cmd tea.Cmd) string {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected a non-nil tea.Cmd")
	}
	ld, ok := cmd().(localDisplayMsg)
	if !ok {
		t.Fatalf("expected localDisplayMsg, got %T", ld)
	}
	return ld.text
}

// newTestWSConn starts a minimal test WS server (accepts and reads until the
// client closes, same pattern as internal/server/hub_test.go) and returns
// the client-side connection, ready to be assigned to client.Client.Conn.
// A copy of the same-named helper in internal/client/client_test.go,
// duplicated here because the two test packages cannot share unexported
// functions with each other.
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
	return conn
}

// newTestClient builds a minimal Client (no network connection: client.New()
// only generates in-memory keys) with its members registered via
// RegisterUser, each under testPub(username) as identity key, so
// LookupMemberKey/LookupUsername behave as on an already-authenticated
// real WS session.
func newTestClient(registered map[string]string) *client.Client {
	c := client.New("127.0.0.1", 0, "self", "", false, client.DeviceAuth{})
	for userID, username := range registered {
		c.RegisterUser(userID, username, testPub(username))
	}
	return c
}

func TestApplyGroupMemberAdded(t *testing.T) {
	cli := newTestClient(map[string]string{
		"uid-host": "alice",
		"uid-eve":  "eve",
	})
	m := &model{}

	newTab := func() *roomTab {
		return &roomTab{
			hostKey:      testKey("alice"),
			cli:          cli,
			groupMembers: []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: testPub("bob")}},
		}
	}

	t.Run("accepted from host adds member and returns a system line", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{
			Member: shared.MemberInfo{Username: "dave", IdentityPub: testPub("dave")},
		})

		line := m.applyGroupMemberAdded(tab, "uid-host", "12:00", string(payload))

		if line == nil || !line.isSystem {
			t.Fatalf("expected a system chatLine, got %+v", line)
		}
		found := false
		for _, mb := range tab.groupMembers {
			if mb.Username == "dave" {
				found = true
			}
		}
		if !found {
			t.Error("dave was not added to tab.groupMembers")
		}
	})

	t.Run("rejected from a non-host sender (anti-spoofing)", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{
			Member: shared.MemberInfo{Username: "mallory", IdentityPub: testPub("mallory")},
		})

		line := m.applyGroupMemberAdded(tab, "uid-eve", "12:00", string(payload))

		if line != nil {
			t.Fatalf("expected nil (announcement discarded), got %+v", line)
		}
		for _, mb := range tab.groupMembers {
			if mb.Username == "mallory" {
				t.Fatal("mallory was added: a non-host member was able to change the group membership")
			}
		}
	})

	t.Run("rejected from an unresolvable sender", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{
			Member: shared.MemberInfo{Username: "zack", IdentityPub: testPub("zack")},
		})

		line := m.applyGroupMemberAdded(tab, "uid-unregistered", "12:00", string(payload))

		if line != nil {
			t.Fatalf("expected nil for unresolvable sender, got %+v", line)
		}
	})

	t.Run("idempotent when the member is already present", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{
			Member: shared.MemberInfo{Username: "bob", IdentityPub: testPub("bob")},
		})

		line := m.applyGroupMemberAdded(tab, "uid-host", "12:00", string(payload))

		if line != nil {
			t.Fatalf("expected nil for an already-present member, got %+v", line)
		}
		if len(tab.groupMembers) != 2 {
			t.Fatalf("expected no duplicate, got %d members", len(tab.groupMembers))
		}
	})

	t.Run("a homonym with a different key is a new member", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{
			Member: shared.MemberInfo{Username: "bob", IdentityPub: testPub("another-bob")},
		})

		if line := m.applyGroupMemberAdded(tab, "uid-host", "12:00", string(payload)); line == nil {
			t.Fatal("a second bob with a different key must be added")
		}
		if len(tab.groupMembers) != 3 {
			t.Fatalf("expected 3 members, got %d", len(tab.groupMembers))
		}
	})

	t.Run("invalid JSON is ignored", func(t *testing.T) {
		tab := newTab()

		line := m.applyGroupMemberAdded(tab, "uid-host", "12:00", "not json")

		if line != nil {
			t.Fatalf("expected nil for invalid payload, got %+v", line)
		}
	})

	t.Run("empty member username is ignored", func(t *testing.T) {
		tab := newTab()
		payload, _ := json.Marshal(groupMemberAddedPayload{Member: shared.MemberInfo{Username: ""}})

		line := m.applyGroupMemberAdded(tab, "uid-host", "12:00", string(payload))

		if line != nil {
			t.Fatalf("expected nil for empty username, got %+v", line)
		}
	})
}

// TestCmdAddMemberGuards covers the synchronous checks of cmdAddMember (host-only,
// rejection on a two-member chat (ratchet DH), empty argument, contact not
// found, contact already a member), all resolved before sending a
// knock, so verifiable without network. The positive path (knock + broadcast) is not
// covered here: it requires real Tor/HTTP.
func TestCmdAddMemberGuards(t *testing.T) {
	baseContacts := []ContactInfo{
		{Username: "bob", IdentityPub: testPub("bob")},
		{Username: "carol", IdentityPub: testPub("carol")},
	}

	newHostModel := func(ratchet, tor, host bool) *model {
		cli := client.New("127.0.0.1", 0, "alice", "", ratchet, client.DeviceAuth{})
		if tor {
			cli.SetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("not used in this test")
			})
		}
		tab := &roomTab{
			groupID:      "g1",
			cli:          cli,
			hostKey:      testKey("bob"),
			groupMembers: []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: testPub("bob")}},
		}
		if host {
			tab.hostKey = testKey("alice")
		}
		return &model{
			tabs:          []*roomTab{tab},
			active:        0,
			consoleIdx:    1,
			contacts:      baseContacts,
			myUsername:    "alice",
			myIdentityPub: testPub("alice"),
		}
	}

	msgText := cmdMsgText

	t.Run("refused outside a group tab", func(t *testing.T) {
		m := newHostModel(false, false, true)
		m.tabs[0].groupID = ""
		text := msgText(t, m.cmdAddMember("bob"))
		if !strings.Contains(text, i18n.T("tui.err_add_member_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused when connected via Tor (not host)", func(t *testing.T) {
		m := newHostModel(false, true, true)
		text := msgText(t, m.cmdAddMember("bob"))
		if !strings.Contains(text, i18n.T("tui.err_add_member_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused on a two-member ratchet DH room", func(t *testing.T) {
		m := newHostModel(true, false, true)
		text := msgText(t, m.cmdAddMember("bob"))
		if !strings.Contains(text, i18n.T("tui.err_add_member_ratchet_dh")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused when another member hosts the room", func(t *testing.T) {
		m := newHostModel(false, false, false)
		text := msgText(t, m.cmdAddMember("bob"))
		if !strings.Contains(text, i18n.T("tui.err_add_member_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused with an empty argument", func(t *testing.T) {
		m := newHostModel(false, false, true)
		text := msgText(t, m.cmdAddMember(""))
		if !strings.Contains(text, i18n.T("tui.err_usage_add_member")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("opens the picker for an unknown contact instead of erroring", func(t *testing.T) {
		m := newHostModel(false, false, true)
		if cmd := m.cmdAddMember("zzz"); cmd != nil {
			t.Fatalf("expected nil tea.Cmd (picker opened), got a command")
		}
		if !m.contactPickerMode || m.contactPickerCmd != client.CmdAddMember || m.contactPickerFilter != "zzz" {
			t.Errorf("expected picker open for client.CmdAddMember filtered on %q, got mode=%v cmd=%v filter=%q",
				"zzz", m.contactPickerMode, m.contactPickerCmd, m.contactPickerFilter)
		}
	})

	t.Run("refused for a contact already in the group", func(t *testing.T) {
		m := newHostModel(false, false, true)
		text := msgText(t, m.cmdAddMember("bob"))
		if !strings.Contains(text, "already a member of this group") {
			t.Errorf("got %q", text)
		}
	})
}

// TestCmdReinviteGuards covers the same synchronous checks as cmdReinvite (host-only,
// empty argument, member not found) plus looking up the
// member by username (case-insensitive) and by local contact-book name, all resolved
// before sending the knock, so verifiable without network.
func TestCmdReinviteGuards(t *testing.T) {
	baseContacts := []ContactInfo{
		{
			Username:    "bob",
			LocalName:   "Bobby",
			IdentityPub: testPub("bob"),
		},
	}
	defaultMembers := []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: testPub("bob")}}

	var invited [][]byte
	newHostModel := func(tor, host bool, groupMembers []GroupMember) *model {
		invited = nil
		cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
		if tor {
			cli.SetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("not used in this test")
			})
		}
		tab := &roomTab{
			groupID:      "g1",
			cli:          cli,
			hostKey:      testKey("bob"),
			groupMembers: groupMembers,
		}
		if host {
			tab.hostKey = testKey("alice")
		}
		tab.setGroupLabels()
		return &model{
			tabs:          []*roomTab{tab},
			active:        0,
			consoleIdx:    1,
			contacts:      baseContacts,
			myUsername:    "alice",
			myIdentityPub: testPub("alice"),
			addRoom: func(roomID string, label string, identityPub ed25519.PublicKey) {
				invited = append(invited, identityPub)
			},
			contactAddresses: func([]byte) []string { return []string{"bobaddr.onion"} },
		}
	}

	msgText := cmdMsgText

	t.Run("refused outside a group tab", func(t *testing.T) {
		m := newHostModel(false, true, defaultMembers)
		m.tabs[0].groupID = ""
		text := msgText(t, m.cmdReinvite("bob"))
		if !strings.Contains(text, i18n.T("tui.err_reinvite_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused when connected via Tor (not host)", func(t *testing.T) {
		m := newHostModel(true, true, defaultMembers)
		text := msgText(t, m.cmdReinvite("bob"))
		if !strings.Contains(text, i18n.T("tui.err_reinvite_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused when another member hosts the room", func(t *testing.T) {
		m := newHostModel(false, false, defaultMembers)
		text := msgText(t, m.cmdReinvite("bob"))
		if !strings.Contains(text, i18n.T("tui.err_reinvite_host_only")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused with an empty argument", func(t *testing.T) {
		m := newHostModel(false, true, defaultMembers)
		text := msgText(t, m.cmdReinvite(""))
		if !strings.Contains(text, i18n.T("tui.err_usage_reinvite")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("opens the picker for a name not in the group instead of erroring", func(t *testing.T) {
		m := newHostModel(false, true, defaultMembers)
		if cmd := m.cmdReinvite("zzz"); cmd != nil {
			t.Fatalf("expected nil tea.Cmd (picker opened), got a command")
		}
		if !m.contactPickerMode || m.contactPickerCmd != client.CmdReinvite || m.contactPickerFilter != "zzz" {
			t.Errorf("expected picker open for client.CmdReinvite filtered on %q, got mode=%v cmd=%v filter=%q",
				"zzz", m.contactPickerMode, m.contactPickerCmd, m.contactPickerFilter)
		}
	})

	t.Run("matches an existing member case-insensitively by username", func(t *testing.T) {
		m := newHostModel(false, true, append([]GroupMember{}, defaultMembers...))
		if cmd := m.cmdReinvite("BOB"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		if len(invited) != 1 || string(invited[0]) != string(testPub("bob")) {
			t.Error("expected bob to be invited again on the host's server")
		}
	})

	t.Run("matches an existing member by local name", func(t *testing.T) {
		m := newHostModel(false, true, append([]GroupMember{}, defaultMembers...))
		if cmd := m.cmdReinvite("Bobby"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		if len(invited) != 1 || string(invited[0]) != string(testPub("bob")) {
			t.Error("expected bob to be invited again on the host's server")
		}
	})
}

// cmdMsgTexts flattens a tea.Cmd (including a tea.Batch of several commands, like
// the one returned by cmdDelContact) and extracts the text of every
// resulting localDisplayMsg.
func cmdMsgTexts(t *testing.T, cmd tea.Cmd) []string {
	t.Helper()
	if cmd == nil {
		return nil
	}
	var out []string
	var flatten func(c tea.Cmd)
	flatten = func(c tea.Cmd) {
		if c == nil {
			return
		}
		switch msg := c().(type) {
		case tea.BatchMsg:
			for _, sub := range msg {
				flatten(sub)
			}
		case localDisplayMsg:
			out = append(out, msg.text)
		case probeResultMsg:
			// cmdActiveSilent()/probeContacts() with a nil dialTor (never the case
			// in production, always the case in these minimal test models) returns
			// an empty probeResultMsg, only to close out m.probing's loop,
			// never text to extract. See probeContacts.
		default:
			t.Fatalf("expected localDisplayMsg or tea.BatchMsg, got %T", msg)
		}
	}
	flatten(cmd)
	return out
}

// TestCmdDelContactRevokesRoomAccess verifies that deleting a contact silently
// revokes its access to every already-open room where we were host and it was
// a member, BEFORE removing it from the contact book, not just deleting it
// from the contact book while leaving it a member of those rooms.
func TestCmdDelContactRevokesRoomAccess(t *testing.T) {
	newBaseContact := func() ContactInfo {
		return ContactInfo{
			Username:    "bob",
			LocalName:   "Bobby",
			IdentityPub: testPub("bob"),
		}
	}

	t.Run("removes the contact from every host tab where it is a member, then deletes it", func(t *testing.T) {
		var banned [][]byte
		var deleted []byte
		tab := &roomTab{
			groupID:      "g1",
			cli:          client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{}),
			online:       []shared.HexKey{testKey("bob")},
			hostKey:      testKey("alice"),
			groupMembers: []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: testPub("bob")}},
		}
		m := &model{
			tabs:          []*roomTab{tab},
			active:        0,
			consoleIdx:    1,
			contacts:      []ContactInfo{newBaseContact()},
			myIdentityPub: testPub("alice"),
			banMember: func(roomID string, identityPub []byte, userID string) bool {
				banned = append(banned, identityPub)
				return false
			},
			deleteContact: func(pub []byte) error {
				deleted = pub
				return nil
			},
		}

		texts := cmdMsgTexts(t, m.cmdDelContact("bob"))

		if len(banned) != 1 || string(banned[0]) != string(testPub("bob")) {
			t.Errorf("expected bob to be removed from the room, got %v", banned)
		}
		if tab.departures[testKey("bob")] != memberBanned {
			t.Error("expected bob to be shown as banned in the tab")
		}
		if deleted == nil {
			t.Error("expected deleteContact to be called")
		}
		if len(m.contacts) != 0 {
			t.Errorf("expected the contact to be removed from m.contacts, got %v", m.contacts)
		}
		if len(texts) != 2 {
			t.Fatalf("expected 2 messages (room revocation + contact_removed), got %v", texts)
		}
		wantBan := fmt.Sprintf(i18n.T("tui.ban_done_offline"), "Bobby (bob)")
		if !strings.Contains(texts[0], wantBan) {
			t.Errorf("expected the first message to be the room revocation (%q), got %q", wantBan, texts[0])
		}
		wantRemoved := fmt.Sprintf(i18n.T("tui.contact_removed"), "Bobby (bob)")
		if texts[1] != wantRemoved {
			t.Errorf("expected the final message to be %q, got %q", wantRemoved, texts[1])
		}
	})

	t.Run("no room to revoke: only the contact_removed message is returned", func(t *testing.T) {
		tab := &roomTab{groupID: "g1", hostKey: testKey("alice")}
		var deleted []byte
		m := &model{
			tabs:       []*roomTab{tab},
			active:     0,
			consoleIdx: 1,
			contacts:   []ContactInfo{newBaseContact()},
			banMember: func(roomID string, identityPub []byte, userID string) bool {
				t.Fatal("banMember should not be called: contact is not a member of any open room")
				return false
			},
			deleteContact: func(pub []byte) error {
				deleted = pub
				return nil
			},
		}

		texts := cmdMsgTexts(t, m.cmdDelContact("bob"))

		if deleted == nil {
			t.Error("expected deleteContact to be called")
		}
		if len(texts) != 1 {
			t.Fatalf("expected only the contact_removed message, got %v", texts)
		}
	})
}

func TestPadName(t *testing.T) {
	cases := []struct {
		name  string
		s     string
		width int
		want  string
	}{
		{"shorter than width is right-padded", "bob", 6, "bob   "},
		{"exact width is unchanged", "alice1", 6, "alice1"},
		{"longer than width is truncated", "alexandria", 6, "alexan"},
		{"empty string is all padding", "", 4, "    "},
		{"zero width truncates to empty", "bob", 0, ""},
		{"multi-byte runes count as one column each", "naïve", 5, "naïve"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := padName(c.s, c.width); got != c.want {
				t.Errorf("padName(%q, %d) = %q, want %q", c.s, c.width, got, c.want)
			}
		})
	}
}

// TestRenderTabBarSlidingWindow verifies that with more than a handful of open
// tabs on a narrow terminal, where the full bar does not fit, a sliding window
// keeps the active tab visible instead of letting it scroll off screen with no
// indication of where it is.
func TestRenderTabBarSlidingWindow(t *testing.T) {
	mkTabs := func(names ...string) []*roomTab {
		tabs := make([]*roomTab, len(names))
		for i, n := range names {
			tabs[i] = &roomTab{name: n}
		}
		return tabs
	}

	t.Run("all tabs fit: no indicators", func(t *testing.T) {
		m := model{tabs: mkTabs("one", "two", "three"), active: 1, myUsername: "alice"}
		m.vp.Width = 80
		out := m.renderTabBar()
		if strings.ContainsAny(out, "‹›") {
			t.Errorf("no arrows expected when every tab fits: %q", out)
		}
		for _, n := range []string{"one", "two", "three"} {
			if !strings.Contains(out, n) {
				t.Errorf("want tab %q in the bar, got %q", n, out)
			}
		}
	})

	t.Run("too many tabs: active at the end stays visible, arrow on the left only", func(t *testing.T) {
		names := []string{"one", "two", "three", "four", "five"}
		m := model{tabs: mkTabs(names...), active: 4, myUsername: "alice"} // "five", the last one
		m.vp.Width = 20                                                    // narrow: not all 5 fit
		out := m.renderTabBar()
		if !strings.Contains(out, "five") {
			t.Fatalf("the active tab must stay visible, got %q", out)
		}
		if !strings.Contains(out, "‹") {
			t.Errorf("want the ‹ indicator for tabs hidden on the left, got %q", out)
		}
		if strings.Contains(out, "›") {
			t.Errorf("no tab hidden on the right: › not expected, got %q", out)
		}
		if w := lipgloss.Width(out); w > m.vp.Width {
			t.Errorf("resulting width %d exceeds the available width %d: %q", w, m.vp.Width, out)
		}
	})

	t.Run("active tab in the middle: the window follows it", func(t *testing.T) {
		names := []string{"one", "two", "three", "four", "five"}
		m := model{tabs: mkTabs(names...), active: 2, myUsername: "alice"} // "three", in the middle
		m.vp.Width = 20
		out := m.renderTabBar()
		if !strings.Contains(out, "three") {
			t.Fatalf("the active tab must stay visible, got %q", out)
		}
		if w := lipgloss.Width(out); w > m.vp.Width {
			t.Errorf("resulting width %d exceeds the available width %d: %q", w, m.vp.Width, out)
		}
	})

	// The "fake tab" holding the active identity is never a real tab (no index
	// in m.tabs): unlike real tabs, it must never end up hidden by the sliding
	// window, under any width condition.
	t.Run("identity prefix always visible, even when not every tab fits", func(t *testing.T) {
		names := []string{"one", "two", "three", "four", "five"}
		m := model{tabs: mkTabs(names...), active: 4, myUsername: "alice"}
		m.vp.Width = 20
		out := m.renderTabBar()
		if !strings.Contains(out, "alice:") {
			t.Fatalf("want the identity prefix \"alice:\" always visible, got %q", out)
		}
		if !strings.Contains(out, "five") {
			t.Fatalf("the active tab must stay visible, got %q", out)
		}
		if w := lipgloss.Width(out); w > m.vp.Width {
			t.Errorf("resulting width %d exceeds the available width %d: %q", w, m.vp.Width, out)
		}
	})
}

func TestResolveNameOrPickerKey(t *testing.T) {
	m := &model{
		contacts: []ContactInfo{
			{Username: "bob", LocalName: "Bobby"},
			{Username: "carol"},
		},
	}

	t.Run("matches by local name", func(t *testing.T) {
		c := m.resolveNameOrPickerKey("Bobby")
		if c == nil || c.Username != "bob" {
			t.Fatalf("expected to resolve bob via local name, got %+v", c)
		}
	})

	t.Run("matches by username when no local name is set", func(t *testing.T) {
		c := m.resolveNameOrPickerKey("carol")
		if c == nil || c.Username != "carol" {
			t.Fatalf("expected to resolve carol via username, got %+v", c)
		}
	})

	t.Run("username also resolves a contact that has a local name", func(t *testing.T) {
		c := m.resolveNameOrPickerKey("bob")
		if c == nil || c.Username != "bob" {
			t.Fatalf("expected to resolve bob via username, got %+v", c)
		}
	})

	t.Run("unknown name returns nil", func(t *testing.T) {
		if c := m.resolveNameOrPickerKey("zzz"); c != nil {
			t.Fatalf("expected nil, got %+v", c)
		}
	})
}

// TestCmdInvite covers the core cryptographic invariant the /grp-add-member guard
// relies on: a room created with exactly 2 total members (me + one invitee) starts
// in ratchet DH mode, one with 3+ starts in SenderKey mode, decided once here,
// never recomputed. The error path (usage, contacts not found) and the
// registration of the members are verified together, without running the network knock
// (the returned tea.Cmd is never invoked).
func TestCmdInvite(t *testing.T) {
	baseContacts := []ContactInfo{
		{
			Username:    "bob",
			IdentityPub: testPub("bob"),
		},
		{
			Username:    "carol",
			IdentityPub: testPub("carol"),
		},
	}

	var registered map[string]bool
	newModel := func() *model {
		registered = map[string]bool{}
		return &model{
			myUsername:    "alice",
			myIdentityPub: testPub("alice"),
			contacts:      baseContacts,
			addRoom: func(roomID string, label string, identityPub ed25519.PublicKey) {
				registered[string(identityPub)] = true
			},
			contactAddresses: func(pub []byte) []string { return []string{string(pub) + ".onion"} },
			inviteTimeout:    time.Second,
		}
	}

	t.Run("refused with no arguments", func(t *testing.T) {
		m := newModel()
		text := cmdMsgText(t, m.cmdInvite(""))
		if !strings.Contains(text, i18n.T("tui.err_usage_invite")) {
			t.Errorf("got %q", text)
		}
	})

	t.Run("refused when a contact is not found", func(t *testing.T) {
		m := newModel()
		text := cmdMsgText(t, m.cmdInvite("bob zzz"))
		if !strings.Contains(text, "zzz") {
			t.Errorf("expected the missing contact name in the error, got %q", text)
		}
		if len(m.tabs) != 0 {
			t.Errorf("expected no tab to be created on error, got %d", len(m.tabs))
		}
	})

	t.Run("inviting exactly one contact creates a two-member ratchet DH room", func(t *testing.T) {
		m := newModel()
		if cmd := m.cmdInvite("bob"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		if len(m.tabs) != 1 {
			t.Fatalf("expected 1 tab to be created, got %d", len(m.tabs))
		}
		tab := m.tabs[0]
		if !tab.cli.RatchetDH() {
			t.Error("expected ratchet DH to be active for a 2-member room")
		}
		if len(tab.groupMembers) != 2 {
			t.Errorf("expected 2 group members, got %d", len(tab.groupMembers))
		}
	})

	t.Run("inviting two or more contacts creates a SenderKey group (no ratchet)", func(t *testing.T) {
		m := newModel()
		if cmd := m.cmdInvite("bob carol"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		tab := m.tabs[0]
		if tab.cli.RatchetDH() {
			t.Error("expected ratchet DH to be inactive for a 3-member room")
		}
		if len(tab.groupMembers) != 3 {
			t.Errorf("expected 3 group members, got %d", len(tab.groupMembers))
		}
		for _, want := range []string{"alice", "bob", "carol"} {
			if !registered[string(testPub(want))] {
				t.Errorf("expected %s registered as a member", want)
			}
		}
	})
}

// TestCmdInviteQueuesPendingContactAndRetriesOnceReady verifies that inviting a
// mix of contacts with and without a valid device does not fail outright, the
// invite is queued (queuePendingInvite) and retried on its own
// (retryPendingInvites) as soon as the other contact has a valid device.
func TestCmdInviteQueuesPendingContactAndRetriesOnceReady(t *testing.T) {
	bobPub := testPub("bob")
	carolPub := testPub("carol")
	contacts := []ContactInfo{
		{
			Username:    "bob",
			IdentityPub: bobPub,
		},
		{
			Username:    "carol",
			IdentityPub: carolPub,
		},
	}
	addrs := map[string][]string{string(bobPub): {"bobaddr.onion"}}
	m := &model{
		myUsername:    "alice",
		myIdentityPub: testPub("alice"),
		contacts:      contacts,
		addRoom: func(roomID string, label string, identityPub ed25519.PublicKey) {
		},
		contactAddresses: func(pub []byte) []string { return addrs[string(pub)] },
		inviteTimeout:    time.Minute,
		consoleIdx:       1,
	}

	texts := cmdMsgTexts(t, m.cmdInvite("bob carol"))
	found := false
	for _, txt := range texts {
		if strings.Contains(txt, "carol") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a queued-invite notice mentioning carol, got %v", texts)
	}
	if len(m.tabs) != 0 {
		t.Fatalf("expected no tab created yet (carol not ready), got %d", len(m.tabs))
	}
	if len(m.pendingInvites) != 1 {
		t.Fatalf("expected exactly one queued invite, got %d", len(m.pendingInvites))
	}
	if !m.pendingInvites[0].pending[testKey("carol")] {
		t.Error("expected carol to be in the pending set of the queued invite")
	}

	// Carol gets a valid device, retryPendingInvites must restart the
	// invite on its own, synchronously.
	addrs[string(carolPub)] = []string{"carolladdr.onion"}

	if cmd := m.retryPendingInvites(carolPub); cmd == nil {
		t.Fatal("expected a non-nil retry cmd once carol becomes ready")
	}
	if len(m.pendingInvites) != 0 {
		t.Errorf("expected the queue to be drained after the retry, got %d entries left", len(m.pendingInvites))
	}
	if len(m.tabs) != 1 {
		t.Fatalf("expected the invite to have been retried and a tab created, got %d tabs", len(m.tabs))
	}
	if len(m.tabs[0].groupMembers) != 3 {
		t.Errorf("expected 3 group members (alice, bob, carol) after the retry, got %d", len(m.tabs[0].groupMembers))
	}
}

// TestPendingInvitesExpireOnProbeSweep verifies that a queued invite expiring:
// the periodic probe cycle (case probeResultMsg, Update()) drops any invite
// whose deadline has already passed, never a retry, only a notice in the
// Console, reusing the same inviteTimeout instead of a dedicated ticker.
func TestPendingInvitesExpireOnProbeSweep(t *testing.T) {
	carolPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		consoleIdx: 0,
		contacts:   []ContactInfo{{Username: "carol", IdentityPub: carolPub}},
		pendingInvites: []*pendingInvite{
			{
				label:   "test-label",
				pending: map[shared.HexKey]bool{client.MemberKeyOf(carolPub): true},
				retry: func(*model) tea.Cmd {
					t.Error("retry must never run on an expired invite")
					return nil
				},
				deadline: time.Now().Add(-time.Minute), // already expired
			},
		},
	}
	mm, cmd := m.Update(probeResultMsg{silent: true})
	m2 := mm.(model)
	if len(m2.pendingInvites) != 0 {
		t.Fatalf("expected the expired invite to be dropped, got %d left", len(m2.pendingInvites))
	}
	texts := cmdMsgTexts(t, cmd)
	found := false
	for _, txt := range texts {
		if strings.Contains(txt, "test-label") && strings.Contains(txt, "carol") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a timeout notice mentioning the label and carol, got %v", texts)
	}
}

// TestActiveDuringSilentProbeReports: /cnt-active while a silent cycle
// runs is not dropped: the running cycle's result is reported as the
// command's, offline contacts in the Console included; a later silent
// cycle stays silent.
func TestActiveDuringSilentProbeReports(t *testing.T) {
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		consoleIdx: 0,
		tabs:       []*roomTab{{name: "Console"}},
		contacts:   []ContactInfo{{Username: "bob", IdentityPub: bobPub}},
		probing:    true,
	}
	m.contactStates = map[shared.HexKey]contactState{}
	m.handleInput("/cnt-active")
	if !m.probeReport {
		t.Fatal("/cnt-active during a silent cycle was dropped")
	}
	result := probeResultMsg{silent: true, results: []contactProbeResult{{netUsername: "bob", netPub: bobPub, username: "bob"}}}
	mm, _ := m.Update(result)
	m2 := mm.(model)
	if m2.probeReport {
		t.Error("the request is still pending after the cycle ended")
	}
	if !consoleLinesContain(m2.tabs[0].lines, "bob") {
		t.Fatalf("no result for bob in the Console: %v", m2.tabs[0].lines)
	}
	before := len(m2.tabs[0].lines)
	m2.probing = true
	mm, _ = m2.Update(result)
	if m3 := mm.(model); len(m3.tabs[0].lines) != before {
		t.Errorf("a later silent cycle wrote %d lines", len(m3.tabs[0].lines)-before)
	}
}

func consoleLinesContain(lines []chatLine, s string) bool {
	for _, l := range lines {
		if strings.Contains(l.text, s) {
			return true
		}
	}
	return false
}

// TestCloneContactsIndependent: changes to a clone never reach the
// original contacts.
func TestCloneContactsIndependent(t *testing.T) {
	orig := []ContactInfo{{Username: "bob"}}
	cl := cloneContacts(orig)
	cl[0].Username = "changed"
	if orig[0].Username != "bob" {
		t.Errorf("clone changes reached the original: %+v", orig[0])
	}
}

// TestPickerItems covers the main branches of pickerItems() for contactPickerCmd:
// saved groups, pending invites, offline members to re-invite, contacts already
// members excluded from /grp-add-member, and the generic text filter.
// pickerKeyToUsername decodes a picker key generated by the "default" branch
// of pickerItems() (contactPickerKey, IdentityPub-based), resolving it back
// to the corresponding contact's username, used by the tests below to
// keep readable assertions even though the key is not the username,
// which would be ambiguous between contacts sharing the same name.
func pickerKeyToUsername(m model, key string) string {
	pub, ok := decodePickerContactKey(key)
	if !ok {
		return key
	}
	if c := m.resolveContactByPub(pub); c != nil {
		return c.Username
	}
	return ""
}

func TestPickerItems(t *testing.T) {
	contacts := []ContactInfo{
		{Username: "bob", LocalName: "Bobby", IdentityPub: bytes.Repeat([]byte{0x01}, ed25519.PublicKeySize)},
		{Username: "carol", Verified: true, IdentityPub: bytes.Repeat([]byte{0x02}, ed25519.PublicKeySize)},
		{Username: "dave", IdentityPub: bytes.Repeat([]byte{0x03}, ed25519.PublicKeySize)},
	}

	t.Run("client.CmdRecall lists saved groups filtered by name", func(t *testing.T) {
		m := model{
			contactPickerCmd: client.CmdRecall,
			savedGroups: []GroupInfo{
				{LocalName: "Team", GroupID: "aaaa"},
				{GroupID: "bbbb"},
			},
		}
		items := m.pickerItems()
		if len(items) != 2 {
			t.Fatalf("expected 2 saved groups, got %d (%v)", len(items), items)
		}
		m.contactPickerFilter = "team"
		items = m.pickerItems()
		if len(items) != 1 || items[0] != "Team" {
			t.Fatalf("expected filter to keep only 'Team', got %v", items)
		}
	})

	t.Run("client.CmdJoin lists pending group knocks", func(t *testing.T) {
		m := model{
			contactPickerCmd: client.CmdJoin,
			pendingKnocks: []pendingKnock{
				{KnockPayload: shared.KnockPayload{GroupID: "g1", FromUsername: "bob"}},
				{KnockPayload: shared.KnockPayload{FromUsername: "no-group"}}, // empty GroupID, discarded
			},
		}
		items := m.pickerItems()
		if len(items) != 1 || items[0] != "g1" {
			t.Fatalf("expected only the pending group invite, got %v", items)
		}
	})

	t.Run("client.CmdReinvite lists only offline group members", func(t *testing.T) {
		tab := &roomTab{
			online:       []shared.HexKey{testKey("bob")}, // bob is connected now
			groupMembers: []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: testPub("bob")}, {Username: "carol", IdentityPub: testPub("carol")}},
		}
		tab.setGroupLabels()
		m := model{
			contactPickerCmd: client.CmdReinvite,
			active:           0,
			tabs:             []*roomTab{tab},
			myUsername:       "alice",
			myIdentityPub:    testPub("alice"),
		}
		items := m.pickerItems()
		if len(items) != 1 || items[0] != memberPickerKey(tab.groupMembers[2]) {
			t.Fatalf("expected only carol (offline, not self), got %v", items)
		}
	})

	t.Run("client.CmdAddMember excludes contacts already in the current group", func(t *testing.T) {
		m := model{
			contactPickerCmd: client.CmdAddMember,
			active:           0,
			tabs: []*roomTab{{
				groupMembers: []GroupMember{{Username: "alice", IdentityPub: testPub("alice")}, {Username: "bob", IdentityPub: contacts[0].IdentityPub}},
			}},
			contacts: contacts,
		}
		items := m.pickerItems()
		for _, it := range items {
			if pickerKeyToUsername(m, it) == "bob" {
				t.Fatalf("bob is already a group member and should have been excluded, got %v", items)
			}
		}
		found := false
		for _, it := range items {
			if u := pickerKeyToUsername(m, it); u == "carol" || u == "dave" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected carol and/or dave to be offered, got %v", items)
		}
	})

	t.Run("client.CmdVerifySafety lists every contact, verified or not", func(t *testing.T) {
		m := model{contactPickerCmd: client.CmdVerifySafety, contacts: contacts}
		items := m.pickerItems()
		found := false
		for _, it := range items {
			if pickerKeyToUsername(m, it) == "carol" {
				found = true
			}
		}
		if !found {
			t.Fatalf("carol is already verified but must still appear in the picker, got %v", items)
		}
	})

	t.Run("client.CmdUnverifySafety lists only verified contacts", func(t *testing.T) {
		m := model{contactPickerCmd: client.CmdUnverifySafety, contacts: contacts}
		items := m.pickerItems()
		if len(items) == 0 {
			t.Fatal("expected at least one verified contact")
		}
		for _, it := range items {
			if c := m.resolveNameOrPickerKey(it); c == nil || !c.Verified {
				t.Fatalf("unverified contact offered: %q (%v)", pickerKeyToUsername(m, it), items)
			}
		}
	})

	t.Run("default branch filters contacts by display name", func(t *testing.T) {
		m := model{contactPickerCmd: client.CmdEdit, contacts: contacts, contactPickerFilter: "bob"}
		items := m.pickerItems()
		if len(items) != 1 || pickerKeyToUsername(m, items[0]) != "bob" {
			t.Fatalf("expected only bob to match the filter, got %v", items)
		}
	})
}

// TestCmdJoin covers the same ratchet DH ↔ SenderKey invariant as TestCmdInvite but
// from the side of whoever ACCEPTS an invite (/grp-join): the decision is recomputed
// independently from the member count of the received knock, and must match the
// one made by the host in cmdInvite/cmdAddMember. The returned tea.Cmd runs
// ConnectWithRetry over the network if invoked: only the synchronous state is
// verified here (tab created, pendingKnocks updated), never the cmd itself.
func TestCmdJoin(t *testing.T) {
	newModel := func(members []shared.MemberInfo) *model {
		return &model{
			myUsername:       "alice",
			contactAddresses: func([]byte) []string { return []string{"bobonion.onion"} },
			contacts: []ContactInfo{
				{
					Username:    "bob",
					IdentityPub: testPub("bob"),
				},
			},
			pendingKnocks: []pendingKnock{
				{KnockPayload: shared.KnockPayload{
					GroupID:         "g1",
					FromUsername:    "bob",
					FromIdentityPub: testPub("bob"), // must match contact.IdentityPub above, resolveContactByPub, never by name
					FromAddr:        "bobonion.onion",
					Members:         members,
				}},
			},
		}
	}

	t.Run("opens the picker for an unknown group invite instead of erroring", func(t *testing.T) {
		m := newModel(nil)
		if cmd := m.cmdJoin("does-not-exist"); cmd != nil {
			t.Fatalf("expected nil tea.Cmd (picker opened), got a command")
		}
		if !m.contactPickerMode || m.contactPickerCmd != client.CmdJoin || m.contactPickerFilter != "does-not-exist" {
			t.Errorf("expected picker open for client.CmdJoin filtered on %q, got mode=%v cmd=%v filter=%q",
				"does-not-exist", m.contactPickerMode, m.contactPickerCmd, m.contactPickerFilter)
		}
		if len(m.tabs) != 0 {
			t.Errorf("expected no tab to be created, got %d", len(m.tabs))
		}
	})

	t.Run("accepting a 2-member invite creates a ratchet DH room", func(t *testing.T) {
		m := newModel([]shared.MemberInfo{{Username: "bob"}, {Username: "alice"}})
		if cmd := m.cmdJoin("g1"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		if len(m.tabs) != 1 {
			t.Fatalf("expected 1 tab, got %d", len(m.tabs))
		}
		tab := m.tabs[0]
		if !tab.cli.RatchetDH() {
			t.Error("expected ratchet DH to be active for a 2-member invite")
		}
		if tab.hostKey != testKey("bob") {
			t.Errorf("expected hostKey of bob, got %q", tab.hostKey)
		}
		if len(m.pendingKnocks) != 0 {
			t.Errorf("expected the accepted knock to be removed from pendingKnocks, got %d remaining", len(m.pendingKnocks))
		}
	})

	t.Run("accepting a 3+-member invite creates a SenderKey group", func(t *testing.T) {
		m := newModel([]shared.MemberInfo{{Username: "bob"}, {Username: "alice"}, {Username: "carol"}})
		if cmd := m.cmdJoin("g1"); cmd == nil {
			t.Fatal("expected a non-nil tea.Cmd")
		}
		tab := m.tabs[0]
		if tab.cli.RatchetDH() {
			t.Error("expected no ratchet DH for a 3-member invite")
		}
		if len(tab.groupMembers) != 3 {
			t.Errorf("expected 3 group members, got %d", len(tab.groupMembers))
		}
	})
}

// TestCmdReconnectTriggersRekeyOnNextInit covers the rekey folded into
// /grp-reconnect: cmdReconnect sets rekeyOnNextInit, and the next "init" frame
// consumes it, triggering RotateSenderKey, once only, not on every init.
// TestCmdMsgSetsPendingReplyToOnlyForShownMessage covers the explicit-reply
// constraint: /grp-msg N is accepted only if N corresponds to a line already shown
// in the active tab (chatLine.gseq), otherwise rejected without touching
// pendingReplyTo.
func TestCmdMsgSetsPendingReplyToOnlyForShownMessage(t *testing.T) {
	tab := &roomTab{name: "room1", lines: []chatLine{{username: "bob", text: "hello", gseq: 27}}}
	m := &model{tabs: []*roomTab{tab}, active: 0, consoleIdx: 0}

	if cmd := m.cmdMsg("99"); cmd == nil {
		t.Fatal("want an error command for a number not shown")
	}
	if tab.pendingReplyTo != 0 {
		t.Errorf("pendingReplyTo must not change for a number not found, got %d", tab.pendingReplyTo)
	}

	if cmd := m.cmdMsg("27"); cmd != nil {
		t.Error("want nil (no error) for a number actually shown")
	}
	if tab.pendingReplyTo != 27 {
		t.Errorf("pendingReplyTo: want 27, got %d", tab.pendingReplyTo)
	}
}

// TestReplySentMsgResetsPendingReplyTo covers the one-shot behavior: the
// reply target is cleared ONLY when replySentMsg arrives (successful send),
// never on a blocked or failed attempt (which never generates this
// message, see sendMessage).
func TestReplySentMsgResetsPendingReplyTo(t *testing.T) {
	tab := &roomTab{name: "room1", pendingReplyTo: 27}
	m := &model{tabs: []*roomTab{tab}, active: 0, ready: true}

	m.Update(replySentMsg{tabIdx: 0})
	if tab.pendingReplyTo != 0 {
		t.Errorf("pendingReplyTo: want 0 after replySentMsg, got %d", tab.pendingReplyTo)
	}
}

func TestCmdReconnectTriggersRekeyOnNextInit(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", true, client.DeviceAuth{})
	cli.Conn = newTestWSConn(t)

	tab := &roomTab{name: "room1", cli: cli, ctx: context.Background()}
	m := &model{tabs: []*roomTab{tab}, active: 0}

	if tab.rekeyOnNextInit {
		t.Fatal("rekeyOnNextInit must not start true")
	}

	m.cmdReconnect()
	if !tab.rekeyOnNextInit {
		t.Fatal("cmdReconnect must set rekeyOnNextInit")
	}

	keyIDBefore := cli.SenderKeyIDForTest()
	initFrame := map[string]any{
		"type": "init",
		"users": []any{
			map[string]any{"user_id": "u1", "username": "peer"},
		},
	}

	cmds := m.handleRoomMsg(0, initFrame)
	if tab.rekeyOnNextInit {
		t.Error("rekeyOnNextInit must be consumed (back to false) after the init")
	}
	for _, cmd := range cmds {
		if cmd != nil {
			cmd()
		}
	}
	if cli.SenderKeyIDForTest() == keyIDBefore {
		t.Error("want a new senderKeyID after the rotation triggered by the init")
	}

	// A second init in the same session must not re-trigger the rotation.
	keyIDAfterFirst := cli.SenderKeyIDForTest()
	cmds = m.handleRoomMsg(0, initFrame)
	for _, cmd := range cmds {
		if cmd != nil {
			cmd()
		}
	}
	if cli.SenderKeyIDForTest() != keyIDAfterFirst {
		t.Error("a second init must not trigger a second rotation")
	}
}

// TestRoomKeepsHomonymMembersApart: two members invited under the same
// username but with different identity keys are two distinct members of
// the room, both online, both named distinctly, and the departure of
// one never marks the other offline.
func TestRoomKeepsHomonymMembersApart(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", false, client.DeviceAuth{})
	tab := &roomTab{cli: cli, groupID: "g1", groupMembers: []GroupMember{
		{Username: "me", IdentityPub: testPub("me")},
		{Username: "bob", IdentityPub: testPub("bob-1")},
		{Username: "bob", IdentityPub: testPub("bob-2")},
	}}
	tab.setGroupLabels()
	m := &model{tabs: []*roomTab{tab}, active: 0, myUsername: "me", myIdentityPub: testPub("me")}

	entry := func(uid, name, who string) map[string]any {
		return map[string]any{"user_id": uid, "username": name, "identity_pub": base64.StdEncoding.EncodeToString(testPub(who))}
	}
	m.handleRoomMsg(0, map[string]any{"type": "init", "users": []any{entry("u-me", "me", "me"), entry("u-b1", "bob", "bob-1")}})
	joined := entry("u-b2", "bob", "bob-2")
	joined["type"] = "user_joined"
	m.handleRoomMsg(0, joined)

	if !tab.isOnline(testKey("bob-1")) || !tab.isOnline(testKey("bob-2")) {
		t.Fatalf("both bobs must be online, online=%v", tab.online)
	}
	if cli.LookupUserID(testKey("bob-1")) != "u-b1" || cli.LookupUserID(testKey("bob-2")) != "u-b2" {
		t.Fatal("each bob must keep its own session userID")
	}
	if a, b := m.memberName(tab, testKey("bob-1")), m.memberName(tab, testKey("bob-2")); a == b {
		t.Errorf("homonyms shown with the same name %q", a)
	}

	m.handleRoomMsg(0, map[string]any{"type": "user_left", "user_id": "u-b1", "reason": "left"})
	if tab.isOnline(testKey("bob-1")) {
		t.Error("the bob who left must be offline")
	}
	if !tab.isOnline(testKey("bob-2")) {
		t.Error("the other bob must still be online")
	}
	if tab.departures[testKey("bob-2")] != memberCrashed || tab.departures[testKey("bob-1")] != memberLeft {
		t.Errorf("departures = %v, want only the first bob as left", tab.departures)
	}
}

// TestParseMsgIDPreservesFullPrecision verifies that msg_id survives a full
// JSON.Marshal→Unmarshal round trip at full uint64 precision: msg_id is a
// random uint64 (Client.Send, crypto/rand) read back via map[string]any, as
// Client.ReadMsg does for every frame, where a JSON number always decodes
// as float64, exact only up to 2^53. msg_id is encoded as a decimal string
// on the wire specifically to avoid this precision loss.
func TestParseMsgIDPreservesFullPrecision(t *testing.T) {
	for i := 0; i < 20; i++ {
		var buf [8]byte
		_, _ = rand.Read(buf[:])
		orig := binary.BigEndian.Uint64(buf[:])

		raw, err := json.Marshal(map[string]any{"msg_id": strconv.FormatUint(orig, 10)})
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}

		if got := parseMsgID(decoded["msg_id"]); got != orig {
			t.Errorf("msgID=%d: round-trip ha dato %d", orig, got)
		}
	}
}

// TestParseMessageUsesSelfEchoCache verifies that with ratchetDH active,
// decrypting the self-echo of our own message bypasses the generic ratchet
// path entirely (the published dhr identifies a PEER key, never our own,
// looking it up in our own outEphRing never finds it) and instead reuses the
// text already known from having written it ourselves. The keyID below is
// deliberately nonexistent: if the bypass did not trigger, DecryptMsg would
// fail for certain ("sender key unavailable"). msgID is deliberately > 2^53
// (full width, as Send() actually generates): a small value like 12345 would
// survive even the float64 precision issue (map[string]any decodes JSON
// numbers as float64, exact only up to 2^53) without ever exposing it, see
// the comment on wsIncoming.MsgID in internal/server/ws.go.
func TestParseMessageUsesSelfEchoCache(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", true, client.DeviceAuth{})
	const msgID = uint64(15850307506488844170)
	cli.SeedSentTextForTest(msgID, "hello")

	tab := &roomTab{cli: cli}
	m := &model{myUsername: "me", tabs: []*roomTab{tab}, active: 0}

	frame := map[string]any{
		"kid":          "keyid-nonexistent",
		"text":         "undecryptable",
		"idx":          float64(0),
		"msg_id":       strconv.FormatUint(msgID, 10),
		"from_user_id": "u1",
	}

	line, _ := m.parseMessage(tab, 0, frame)
	if line == nil {
		t.Fatal("want a chatLine from the cached self-echo")
	}
	if line.text != "hello" {
		t.Errorf("want text from the cache %q, got %q", "hello", line.text)
	}
	if line.username != "me" {
		t.Errorf("want username 'me' (self-echo), got %q", line.username)
	}
	if _, _, ok := cli.TakeSentText(msgID); ok {
		t.Error("the msgID should have been consumed by parseMessage, no longer available")
	}
}

// buildDeviceSignedFrame builds an incoming message frame from
// "uid-"+from, encrypted with chain0 at position 0 under keyid-device-tag
// and signed by signer for room g1, helper shared by the tests below.
func buildDeviceSignedFrame(t *testing.T, chain0 []byte, signer *keymodel.DeviceKey, from, text string) map[string]any {
	t.Helper()
	enc, err := client.EncryptTestSealedFrame(chain0, 0, from, text)
	if err != nil {
		t.Fatalf("EncryptTestSealedFrame: %v", err)
	}
	return map[string]any{
		"kid":          "keyid-device-tag",
		"text":         enc,
		"idx":          float64(0),
		"sig":          keymodel.EncodeSig(signer.Sign(keymodel.RoomMsgMsg("g1", "keyid-device-tag", 0, 0, 0, enc))),
		"from_user_id": "uid-" + from,
	}
}

// newDeviceTagTest returns a model whose active tab is room g1 with
// member alice, the chain alice's messages are encrypted with, and,
// when withDevice, alice's device as the host showed it.
func newDeviceTagTest(t *testing.T, contact ContactInfo, withDevice bool) (*model, *roomTab, []byte, *keymodel.DeviceKey) {
	t.Helper()
	senderKey := make([]byte, 32)
	rand.Read(senderKey)
	chain0 := shared.InitChainKey(senderKey)
	cli := client.New("127.0.0.1", 0, "me", "g1", false, acceptMembers())
	cli.SeedPeerChainForTest("keyid-device-tag", chain0, 0)
	cli.RegisterUser("uid-alice", "alice", testPub("alice"))
	var dev *keymodel.DeviceKey
	if withDevice {
		dev = testMemberDevice(t, cli, "uid-alice", "alice")
	} else {
		dev, _ = keymodel.GenerateDeviceKey()
	}
	tab := &roomTab{cli: cli}
	m := &model{myUsername: "me", tabs: []*roomTab{tab}, active: 0, contacts: []ContactInfo{contact}}
	return m, tab, chain0, dev
}

// TestParseMessageDeviceSignature: a message signed by the device the
// host showed for its sender is valid and tagged with that device; the
// first device seen for a contact is adopted without the "new" mark.
func TestParseMessageDeviceSignature(t *testing.T) {
	var savedContact, savedPub []byte
	m, tab, chain0, dev := newDeviceTagTest(t, ContactInfo{Username: "alice", IdentityPub: testPub("alice")}, true)
	m.onContactDevicePub = func(contactPub, pub []byte) error {
		savedContact, savedPub = contactPub, pub
		return nil
	}
	line, _ := m.parseMessage(tab, 0, buildDeviceSignedFrame(t, chain0, dev, "alice", "hello"))
	if line == nil || line.text != "hello" {
		t.Fatal("want the chatLine")
	}
	if line.sigStatus != sigOK {
		t.Fatalf("sigStatus = %v, want ok", line.sigStatus)
	}
	if line.deviceTag != deviceTagOf(dev.Public()) || line.deviceTagNew {
		t.Errorf("deviceTag = %q new=%v, want %q", line.deviceTag, line.deviceTagNew, deviceTagOf(dev.Public()))
	}
	if !bytes.Equal(m.contacts[0].KnownDevicePub, dev.Public().Sign.Ed) {
		t.Error("KnownDevicePub not adopted")
	}
	if !bytes.Equal(savedContact, testPub("alice")) || !bytes.Equal(savedPub, dev.Public().Sign.Ed) {
		t.Errorf("onContactDevicePub not called correctly: contact=%x pub=%x", savedContact, savedPub)
	}
}

// TestParseMessageDeviceTagChanged: a contact writing from a device other
// than the last one seen gets the "new" mark, never a rejection.
func TestParseMessageDeviceTagChanged(t *testing.T) {
	old, _ := keymodel.GenerateDeviceKey()
	m, tab, chain0, dev := newDeviceTagTest(t, ContactInfo{Username: "alice", IdentityPub: testPub("alice"), KnownDevicePub: old.Public().Sign.Ed}, true)
	line, _ := m.parseMessage(tab, 0, buildDeviceSignedFrame(t, chain0, dev, "alice", "hello"))
	if line == nil || line.sigStatus != sigOK || !line.deviceTagNew {
		t.Fatalf("want a valid line marked as from a new device, got %+v", line)
	}
	if !bytes.Equal(m.contacts[0].KnownDevicePub, dev.Public().Sign.Ed) {
		t.Error("KnownDevicePub must follow the device seen last")
	}
}

// TestParseMessageDeviceSignatureInvalid: a message not signed by the
// sender's device is shown as invalid, without a device tag and without
// touching the contact; before the sender's device is known it is
// pending.
func TestParseMessageDeviceSignatureInvalid(t *testing.T) {
	m, tab, chain0, _ := newDeviceTagTest(t, ContactInfo{Username: "alice", IdentityPub: testPub("alice")}, true)
	wrong, _ := keymodel.GenerateDeviceKey()
	line, _ := m.parseMessage(tab, 0, buildDeviceSignedFrame(t, chain0, wrong, "alice", "hello"))
	if line == nil || line.text != "hello" {
		t.Fatal("an invalid signature must never prevent decrypting/showing the message")
	}
	if line.sigStatus != sigFailed || line.deviceTag != "" {
		t.Errorf("sigStatus=%v deviceTag=%q, want failed and no tag", line.sigStatus, line.deviceTag)
	}
	if len(m.contacts[0].KnownDevicePub) != 0 {
		t.Error("KnownDevicePub updated by an invalid signature")
	}

	m, tab, chain0, dev := newDeviceTagTest(t, ContactInfo{Username: "alice", IdentityPub: testPub("alice")}, false)
	if line, _ := m.parseMessage(tab, 0, buildDeviceSignedFrame(t, chain0, dev, "alice", "hello")); line == nil || line.sigStatus != sigPending {
		t.Fatalf("sender's device unknown: want pending, got %+v", line)
	}
}

// TestSendCachesTextForSelfEcho covers the Send()→TakeSentText round trip at
// the Client level: the text is cached only on a successful send, and is
// consumed exactly once.
func TestSendCachesTextForSelfEcho(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", true, client.DeviceAuth{})
	cli.Conn = newTestWSConn(t)

	msgID, err := cli.Send(context.Background(), "hello")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	text, _, ok := cli.TakeSentText(msgID)
	if !ok || text != "hello" {
		t.Fatalf("want cached text %q, ok=true; got %q, ok=%v", "hello", text, ok)
	}
	if _, _, ok := cli.TakeSentText(msgID); ok {
		t.Error("TakeSentText must consume the entry: a second call must not find it")
	}
}

// TestInvitePickerFilter covers the search in the /grp-invite picker:
// typing filters by local name or username, Space stays dedicated to the
// selection toggle (it never enters the filter text, unlike the
// single-selection picker /cnt-info-/cnt-edit where Space has nothing else to
// do), and an existing selection survives the filter changing because
// inviteSelected is indexed by username, not by list position.
func TestInvitePickerFilter(t *testing.T) {
	m := &model{
		tabs:   []*roomTab{},
		active: 0,
		contacts: []ContactInfo{
			{Username: "bob123", LocalName: "Bob"},
			{Username: "carol456", LocalName: "Carol"},
			{Username: "dave789"},
		},
		invitePickerMode: true,
		inviteCandidates: []string{"bob123", "carol456", "dave789"},
		inviteSelected:   make(map[string]bool),
	}

	press := func(msg tea.KeyMsg) {
		mm, _ := m.Update(msg)
		*m = mm.(model)
	}

	// Typing "bob" filters down to a single entry (by local name, not literal username).
	press(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("bob")})
	items := m.inviteFilteredCandidates()
	if len(items) != 1 || items[0] != "bob123" {
		t.Fatalf("want only 'bob123' with filter 'bob', got %v", items)
	}

	// Space selects the highlighted (filtered) entry, it never ends up in the filter text.
	press(tea.KeyMsg{Type: tea.KeySpace})
	if m.inviteFilter != "bob" {
		t.Errorf("the filter must not change on Space, got %q", m.inviteFilter)
	}
	if !m.inviteSelected["bob123"] {
		t.Error("want 'bob123' selected after Space")
	}

	// Backspace removes the last filter character, widening the results again,
	// the existing selection on bob123 must survive (indexed by username).
	press(tea.KeyMsg{Type: tea.KeyBackspace})
	press(tea.KeyMsg{Type: tea.KeyBackspace})
	press(tea.KeyMsg{Type: tea.KeyBackspace})
	if m.inviteFilter != "" {
		t.Errorf("want an empty filter after 3 backspaces on 'bob', got %q", m.inviteFilter)
	}
	items = m.inviteFilteredCandidates()
	if len(items) != 3 {
		t.Fatalf("want all 3 contacts with the empty filter, got %v", items)
	}
	if !m.inviteSelected["bob123"] {
		t.Error("the bob123 selection must not disappear when the filter widens")
	}
}

// TestFileChunkAckRoutedViaSendingRegistry verifies that "file_chunk_ack"
// looks up the transfer in outgoingTransfersSending, not in outgoingTransfers:
// the latter is cleared the instant the real send starts (the three call
// sites of startSendingChunks), so an ack lookup against it would never reach
// the sending goroutine once sending has begun. Here the transfer is
// registered ONLY in outgoingTransfersSending, matching what
// startSendingChunks actually does.
func TestFileChunkAckRoutedViaSendingRegistry(t *testing.T) {
	ft := &outgoingFileTransfer{
		transferID: "t1",
		ackCh:      make(chan fileChunkAckEvent, 4),
	}
	m := &model{
		tabs:                     []*roomTab{{cli: client.New("127.0.0.1", 0, "me", "", false, client.DeviceAuth{})}},
		outgoingTransfersSending: map[string]*outgoingFileTransfer{"t1": ft},
	}

	m.handleRoomMsg(0, map[string]any{
		"type":         "file_chunk_ack",
		"from_user_id": "peer1",
		"transfer_id":  "t1",
		"seq":          float64(3),
	})

	select {
	case ev := <-ft.ackCh:
		if ev.seq != 3 || ev.fromUserID != "peer1" {
			t.Errorf("want {seq:3 fromUserID:peer1}, got %+v", ev)
		}
	default:
		t.Fatal("the ack didn't arrive on ft.ackCh, the lookup didn't find the transfer")
	}
}

// newRecordingWSConn starts a test WS server that decodes every incoming
// frame into map[string]any and queues a copy on recorded, used to verify
// EXACTLY which frames a Client writes (to_user_ids, seq, payload) without
// simulating multiple real connections: a single Client/single WS connection
// still writes one frame per logical recipient, distinguishable by the
// to_user_ids field.
func newRecordingWSConn(t *testing.T) (*websocket.Conn, <-chan map[string]any) {
	t.Helper()
	recorded := make(chan map[string]any, 256)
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
			recorded <- v
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return conn, recorded
}

// TestStartSendingChunksResumeCatchUp covers a real resume: a recipient
// (userB) joins mid-transfer via resumeCh with fromByte=0 (has nothing yet),
// it must receive both the chunks already sent to userA (catch-up, same
// bytes, new seqs) and every subsequent chunk through completion, exactly
// like userA. An auto-acker consumes every recorded frame and immediately
// acks for each recipient listed in to_user_ids, avoiding manual
// synchronization with the exact interleaving of the sending goroutine.
func TestStartSendingChunksResumeCatchUp(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", false, client.DeviceAuth{})
	conn, recorded := newRecordingWSConn(t)
	cli.Conn = conn

	const chunkSize = 1024
	const numChunks = 5
	ciphertext := make([]byte, numChunks*chunkSize)
	for i := range ciphertext {
		ciphertext[i] = byte(i / chunkSize) // each chunk filled with its own index: 0,1,2,3,4
	}

	tab := &roomTab{cli: cli, ctx: context.Background()}
	m := model{
		tabs:                         []*roomTab{tab},
		fileWarpChunkSizeKiB:         1, // 1024 bytes/chunk
		fileWarpMaxInFlightChunks:    2,
		fileTransferReconnectTimeout: 5 * time.Second,
	}
	ft := &outgoingFileTransfer{
		transferID: "resume-test",
		tabIdx:     0,
		fileName:   "test.bin",
		ciphertext: ciphertext,
		preset:     "warp",
		accepted:   []string{"userA"},
	}

	cmd := m.startSendingChunks(ft)
	if ft.ackCh == nil || ft.resumeCh == nil {
		t.Fatal("ackCh/resumeCh not set by startSendingChunks")
	}

	var mu sync.Mutex
	seenByUser := make(map[string]map[int]bool) // username → chunk index (payload[0]) seen

	stop := make(chan struct{})
	go func() {
		for {
			select {
			case frame := <-recorded:
				toUsers, _ := frame["to_user_ids"].([]any)
				seqF, _ := frame["seq"].(float64)
				payloadB64, _ := frame["payload"].(string)
				payload, _ := base64.StdEncoding.DecodeString(payloadB64)
				chunkIdx := -1
				if len(payload) > 0 {
					chunkIdx = int(payload[0])
				}
				mu.Lock()
				for _, u := range toUsers {
					uname, _ := u.(string)
					if seenByUser[uname] == nil {
						seenByUser[uname] = make(map[int]bool)
					}
					seenByUser[uname][chunkIdx] = true
				}
				mu.Unlock()
				// Deliberate delay: without it, with a single recipient (userA) and
				// window=2, the entire 5-chunk transfer would finish in microseconds, before
				// the test can even get the resume event for userB through.
				time.Sleep(15 * time.Millisecond)
				for _, u := range toUsers {
					uname, _ := u.(string)
					select {
					case ft.ackCh <- fileChunkAckEvent{seq: uint64(seqF), fromUserID: uname}:
					default:
					}
				}
			case <-stop:
				return
			}
		}
	}()
	defer close(stop)

	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()

	// Wait for the transfer to have actually started for userA before letting
	// userB join, a weak condition (just 1 chunk), robust against the
	// goroutine scheduling order.
	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		started := len(seenByUser["userA"]) > 0
		mu.Unlock()
		if started {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timeout waiting for the first chunk for userA")
		case <-time.After(10 * time.Millisecond):
		}
	}

	// isNewAccept: true, simulates the "re-admitted" fallback (case "file_accept"
	// in Update()) for a genuine first acceptance arriving after sending had
	// already started toward userA, not a bare file_resume: a file_resume from a
	// recipient that was never accepted is ignored, see
	// fileResumeEvent.isNewAccept.
	ft.resumeCh <- fileResumeEvent{memberKey: "userB", toUserID: "userB", fromByte: 0, isNewAccept: true}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout: startSendingChunks didn't complete the transfer")
	}

	mu.Lock()
	defer mu.Unlock()
	for idx := 0; idx < numChunks; idx++ {
		if !seenByUser["userA"][idx] {
			t.Errorf("userA: chunk %d missing", idx)
		}
		if !seenByUser["userB"][idx] {
			t.Errorf("userB: chunk %d missing (recovery/resume didn't work)", idx)
		}
	}
}

// runCmdTree runs cmd and, recursively, every sub-command of any resulting
// tea.BatchMsg, the same work the bubbletea runtime would do (in separate
// goroutines, here synchronous) for a tea.Batch(...) returned by
// Update()/its handlers.
func runCmdTree(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			runCmdTree(sub)
		}
	}
}
