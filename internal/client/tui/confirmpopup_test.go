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
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

func confirmTestModel() model {
	return model{tabs: []*roomTab{{isConsole: true}}, consoleIdx: 0, torTabIdx: -1, pingTabIdx: -1}
}

// TestSelfConfirmedPopup: a sibling confirmed this device: a pop-up and
// a Console line say so.
func TestSelfConfirmedPopup(t *testing.T) {
	res, _ := confirmTestModel().Update(selfConfirmedMsg{})
	m := res.(model)
	want := i18n.T("devices.self_confirmed")
	if m.choice == nil || m.choice.text != want {
		t.Fatalf("pop-up %+v, want %q", m.choice, want)
	}
	if lines := m.tabs[0].lines; len(lines) == 0 || !strings.Contains(lines[len(lines)-1].text, want) {
		t.Fatalf("Console does not say %q", want)
	}
}

// TestIndoorConfirmedPopup: an indoor sync that confirmed a device shows
// its outcome in a pop-up on both devices.
func TestIndoorConfirmedPopup(t *testing.T) {
	for _, o := range []devicenet.IndoorOutcome{
		{Result: devicenet.IndoorConfirmedPeer, Label: "phone"},
		{Result: devicenet.IndoorConfirmedHere},
		{Result: devicenet.IndoorConfirmedHere, OtherNetwork: true},
	} {
		m := confirmTestModel()
		res, _ := m.Update(indoorSyncDoneMsg{outcome: o})
		m = res.(model)
		want := devicenet.IndoorOutcomeLine(o, "/net-indoor-sync", "/dev-confirm")
		if m.choice == nil || m.choice.text != want {
			t.Errorf("%+v: pop-up %+v, want %q", o, m.choice, want)
		}
	}
	res, _ := confirmTestModel().Update(indoorSyncDoneMsg{outcome: devicenet.IndoorOutcome{Result: devicenet.IndoorSynced}})
	if m := res.(model); m.choice != nil {
		t.Errorf("a plain sync opened a pop-up: %q", m.choice.text)
	}
}

// TestSiblingConfirmedPopup: /dev-confirm accepted the code: a pop-up
// says the device is confirmed; a wrong code opens none.
func TestSiblingConfirmedPopup(t *testing.T) {
	m := confirmTestModel()
	m.confirmSibling = func([]byte, string, string) error { return nil }
	target := SiblingInfo{DeviceID: []byte{1, 2}, Label: "phone"}
	m.cmdConfirmSibling(target, "pwd", "CODE")
	want := fmt.Sprintf(i18n.T("tui.sibling_confirmed"), siblingName(target))
	if m.choice == nil || m.choice.text != want {
		t.Fatalf("pop-up %+v, want %q", m.choice, want)
	}

	m = confirmTestModel()
	m.confirmSibling = func([]byte, string, string) error { return keystore.ErrConfirmCode }
	m.cmdConfirmSibling(target, "pwd", "WRONG")
	if m.choice != nil {
		t.Fatalf("a wrong code opened a pop-up: %q", m.choice.text)
	}
}

// TestDevListCloseCancelsNothing: closing with Esc the device list of
// /dev-list before picking a device writes nothing; closing /dev-remove,
// or the list once a device is picked, says the removal is cancelled.
func TestDevListCloseCancelsNothing(t *testing.T) {
	esc := tea.KeyMsg{Type: tea.KeyEsc}
	m := confirmTestModel()
	m.removeStep, m.removeFromList = removePick, true
	if handled, cmd := m.updateDeviceRemove(esc); !handled || cmd != nil {
		t.Fatalf("/dev-list closed: handled %v, cmd %v", handled, cmd != nil)
	}
	if m.removeStep != removeIdle {
		t.Fatal("/dev-list still open after Esc")
	}

	for _, c := range []struct {
		step     removeStep
		fromList bool
	}{{removePick, false}, {removeKind, true}, {removeKind, false}} {
		m := confirmTestModel()
		m.removeStep, m.removeFromList = c.step, c.fromList
		_, cmd := m.updateDeviceRemove(esc)
		if cmd == nil {
			t.Fatalf("step %v from list %v: no message", c.step, c.fromList)
		}
		if msg, ok := cmd().(localDisplayMsg); !ok || !strings.Contains(msg.text, i18n.T("tui.remove_cancelled")) {
			t.Fatalf("step %v from list %v: %#v", c.step, c.fromList, cmd())
		}
	}
}

// TestQueuedPopupOpensAtOnce: answering a pop-up opens the next queued
// one at once.
func TestQueuedPopupOpensAtOnce(t *testing.T) {
	m := confirmTestModel()
	m.confirmedPopup("a", "first")
	m.confirmedPopup("b", "second")
	if m.choice == nil || m.choice.text != "first" {
		t.Fatalf("open pop-up %+v, want first", m.choice)
	}
	m.updateChoice(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'o'}})
	if m.choice == nil || m.choice.text != "second" {
		t.Fatalf("after Ok the open pop-up is %+v, want second", m.choice)
	}
}

// TestConfirmShowAbovePopup: a confirmation code a sibling asked to show
// is drawn above a queued confirmation pop-up, since it takes the keys.
func TestConfirmShowAbovePopup(t *testing.T) {
	m := confirmTestModel()
	m.ready, m.lastTermW, m.lastTermH = true, 100, 30
	m.confirmedPopup("a", "popup-text")
	m.confirmShow = &ConfirmCode{From: "sib", Code: "ABCDEFGH"}
	if v := m.View(); !strings.Contains(v, "ABCDEFGH") || strings.Contains(v, "popup-text") {
		t.Fatalf("the code is not drawn above the pop-up:\n%s", v)
	}
	m.confirmShow = nil
	if v := m.View(); !strings.Contains(v, "popup-text") {
		t.Fatalf("the pop-up is not drawn after the code closes:\n%s", v)
	}
}

// TestConfirmHintPopup: a sibling valid on the other devices and to
// confirm here: a pop-up and a Console line propose /dev-confirm.
func TestConfirmHintPopup(t *testing.T) {
	res, _ := confirmTestModel().Update(confirmHintMsg("netbook"))
	m := res.(model)
	want := i18n.T("devices.confirm_hint", "netbook")
	if m.choice == nil || m.choice.text != want {
		t.Fatalf("pop-up %+v, want %q", m.choice, want)
	}
	if lines := m.tabs[0].lines; len(lines) == 0 || !strings.Contains(lines[len(lines)-1].text, want) {
		t.Fatalf("Console does not say %q", want)
	}
}

// TestAttackConfirmCodeHiddenWhileLocked: whoever picks up a locked
// device does not read the confirmation code a sibling asked to show.
func TestAttackConfirmCodeHiddenWhileLocked(t *testing.T) {
	m := confirmTestModel()
	m.ready, m.lastTermW, m.lastTermH = true, 100, 30
	m.confirmShow = &ConfirmCode{From: "sib", Code: "ABCDEFGH"}
	m.interfaceLocked = true
	if v := m.View(); strings.Contains(v, "ABCDEFGH") {
		t.Fatalf("the code is shown while the interface is locked:\n%s", v)
	}
	m.interfaceLocked = false
	if v := m.View(); !strings.Contains(v, "ABCDEFGH") {
		t.Fatalf("the code is not shown once unlocked:\n%s", v)
	}
}
