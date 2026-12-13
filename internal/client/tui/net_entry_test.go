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
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestNetShowCard: /net-show-card shows the card and opens the entry,
// Esc closes both; an entry session hides the card for the two codes and
// its end is reported in Console; a device with siblings is asked to
// leave its network first, and once out the card opens.
func TestNetShowCard(t *testing.T) {
	card := devicenet.NetworkCard{Entry: keystore.SiblingEntry{DeviceID: []byte{1}, Label: "E"}, Address: "e.onion"}
	var siblings bool
	var left string
	opened, closed := 0, 0
	m := newModel(TUIParams{
		MyAddr: "a.onion",
		NetworkCard: func() (devicenet.NetworkCard, error) {
			if siblings {
				return devicenet.NetworkCard{}, keystore.ErrNetEntrySiblings
			}
			return card, nil
		},
		OpenEntry: func(p devicenet.IndoorPrompts, done func(string, error)) func() {
			opened++
			return func() { closed++ }
		},
		LeaveNetwork: func(password string, done func(int, int)) error {
			left, siblings = password, false
			return nil
		},
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	m = next.(model)

	m.cmdNetShowCard()
	if !m.qrShowActive || !m.qrShowNetCard || opened != 1 || !strings.Contains(m.View(), "Network card of E") {
		t.Fatalf("card not shown:\n%s", m.View())
	}
	m.inputBlockedUntil = time.Time{}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(model)
	if m.qrShowActive || closed != 1 || m.netEntryBusy || !consoleLinesContain(m.tabs[m.consoleIdx].lines, "Network card closed") {
		t.Fatal("Esc did not close the card and the entry")
	}

	m.cmdNetShowCard()
	next, _ = m.Update(indoorPromptMsg{show: "ABCDEFGH"})
	m = next.(model)
	if m.qrShowActive {
		t.Fatal("the card stays over the codes")
	}
	ask := &indoorAsk{label: "A", reply: make(chan string, 1)}
	next, _ = m.Update(indoorPromptMsg{ask: ask})
	m = next.(model)
	if v := m.View(); !strings.Contains(v, "ABCDEFGH") || !strings.Contains(v, "Confirmation code shown on the screen of A:") {
		t.Fatalf("own code and the other's prompt not together:\n%s", v)
	}
	m.inputBlockedUntil = time.Time{}
	for _, r := range "JKFQDYYB" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)
	if got := <-ask.reply; got != "JKFQDYYB" {
		t.Fatalf("reply %q", got)
	}
	next, _ = m.Update(netEntryDoneMsg{label: "A", entering: true})
	m = next.(model)
	if m.netEntryBusy || !consoleLinesContain(m.tabs[m.consoleIdx].lines, "This device entered the network of A") {
		t.Fatal("entry not reported")
	}

	siblings = true
	m.cmdNetShowCard()
	if m.qrShowActive || m.choice == nil || !strings.Contains(m.choice.text, "must first leave this one. Leave now?") {
		t.Fatal("a device with siblings not asked to leave its network")
	}
	if m.choice.pick(&m, 1) != nil || m.pwdMode == 11 || left != "" {
		t.Fatal("Cancel went on")
	}
	m.choice = nil

	m.cmdNetShowCard()
	m.choice.pick(&m, 0)
	m.choice = nil
	if m.pwdMode != 11 || m.netPwdThen == nil {
		t.Fatal("network password not asked")
	}
	opened = 0
	m.netPwdThen(&m, "pw")
	if left != "pw" || !m.qrShowActive || !m.qrShowNetCard || opened != 1 || !consoleLinesContain(m.tabs[m.consoleIdx].lines, "now forms a network of its own") {
		t.Fatalf("card not shown after leaving:\n%s", m.View())
	}
}

// TestNetAddDevice: /net-add-device takes the card's URI, asks the network
// password and then runs the entry; a text that is not a card is refused.
func TestNetAddDevice(t *testing.T) {
	card := devicenet.NetworkCard{Entry: keystore.SiblingEntry{DeviceID: []byte{1}, Label: "E"}, Address: "e.onion"}
	got := make(chan string, 1)
	m := newModel(TUIParams{
		MyAddr: "a.onion",
		AddDevice: func(_ context.Context, c devicenet.NetworkCard, password string, _ devicenet.IndoorPrompts) (string, error) {
			got <- password + " " + c.Address
			return c.Entry.Label, nil
		},
	})
	next, _ := m.Update(m.cmdNetAddDevice("nu-net://not-a-card")())
	m = next.(model)
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "not a valid network card") {
		t.Fatal("a wrong card was not refused")
	}
	m.cmdNetAddDevice(devicenet.NetworkCardURI(card))
	if m.pwdMode != 11 || m.netPwdThen == nil {
		t.Fatal("network password not asked")
	}
	cmd := m.netPwdThen(&m, "pw")
	if !m.netEntryBusy || cmd == nil {
		t.Fatal("entry not started")
	}
	for _, c := range cmd().(tea.BatchMsg) {
		if c == nil {
			continue
		}
		go c()
	}
	select {
	case g := <-got:
		if g != "pw e.onion" {
			t.Fatalf("AddDevice got %q", g)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AddDevice not called")
	}
}

// TestNetLeave: /net-leave asks to confirm, then the network password;
// the device leaves and the delivery of the notice is reported later in
// Console. "Cancel" and a device alone change nothing.
func TestNetLeave(t *testing.T) {
	var gotPassword string
	alone := false
	var done func(int, int)
	m := newModel(TUIParams{MyAddr: "a.onion", LeaveNetwork: func(password string, d func(int, int)) error {
		if alone {
			return keystore.ErrNetLeaveAlone
		}
		gotPassword, done = password, d
		return nil
	}})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	m = next.(model)

	m.cmdNetLeave()
	if m.choice == nil || !strings.Contains(m.choice.text, "Leave the network of devices?") {
		t.Fatal("no confirmation asked")
	}
	if m.choice.pick(&m, 1) != nil || m.pwdMode == 11 {
		t.Fatal("Cancel asked the network password")
	}
	m.choice = nil

	m.cmdNetLeave()
	m.choice.pick(&m, 0)
	m.choice = nil
	if m.pwdMode != 11 || m.netPwdThen == nil {
		t.Fatal("network password not asked")
	}
	cmd := m.netPwdThen(&m, "pw")
	if gotPassword != "pw" || cmd == nil || !consoleLinesContain(m.tabs[m.consoleIdx].lines, "now forms a network of its own") {
		t.Fatal("device not taken out of its network")
	}
	done(1, 2)
	next, _ = m.Update(cmd())
	m = next.(model)
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "1 of 2 former devices received the exit") {
		t.Fatal("delivery of the leave notice not reported")
	}

	alone = true
	m.cmdNetLeave()
	m.choice.pick(&m, 0)
	m.choice = nil
	if msg := m.netPwdThen(&m, "pw")(); msg == nil {
		t.Fatal("a device alone not refused")
	}
}

// TestLeftAsk: a former sibling that left the network and hosts the open
// identity raises the question "was it you?". "It was me" asks the
// leave code, refuses a wrong one, and with the right one closes the
// question and keeps the device; "lost or seized" closes it and opens the seizure
// procedure with the guide in place of the remote nuke, out of reach
// once out of the network, then the time of the seizure.
func TestLeftAsk(t *testing.T) {
	id := []byte{7}
	left := []keystore.LeftNetwork{{DeviceID: id, Label: "tablet", At: time.Now().Add(-time.Hour)}}
	var done [][]byte
	m := newModel(TUIParams{MyAddr: "a.onion",
		LeftAsks: func() []keystore.LeftNetwork { return left },
		LeftDone: func(x []byte) error { done = append(done, x); left = nil; return nil },
		LeftCosign: func(l keystore.LeftNetwork) devicenet.Cosign {
			return devicenet.Cosign{Requester: l.DeviceID, RequesterName: "tablet",
				Prompt: "Leave code shown on the screen of tablet:",
				Check: func(code string) error {
					if code != "CODE2345" {
						return keystore.ErrConfirmCode
					}
					return nil
				},
				Confirm: func(string) (string, error) {
					done, left = append(done, l.DeviceID), nil
					return "tablet stays valid in the identities it hosts.", nil
				}}
		},
		OwnDevices: func() []keystore.OwnDevice {
			return []keystore.OwnDevice{{ID: keymodel.KeyID{1}, Label: "tablet", Sibling: id, State: keymodel.Valid}}
		},
		SiblingDevices: func() []SiblingInfo { return nil },
		RemoteNuke:     func([]byte, string, time.Time) error { return nil },
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	m = next.(model)

	m.choiceTrigger()
	if m.choice == nil || !strings.Contains(m.choice.text, "tablet left the network of devices on") {
		t.Fatal("no question about the device that left")
	}
	next, _ = m.Update(m.choice.pick(&m, 0)())
	m = next.(model)
	m.choice = nil
	if m.cosignStep != cosignCode || !strings.Contains(m.View(), "Leave code shown on the screen of tablet:") {
		t.Fatalf("leave code not asked:\n%s", m.View())
	}
	typeCode := func(code string) {
		m.inputBlockedUntil = time.Time{}
		for _, r := range code {
			next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			m = next.(model)
		}
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = next.(model)
	}
	typeCode("AAAAAAAA")
	if len(done) != 0 || m.cosignStep != cosignCode {
		t.Fatal("a wrong leave code accepted")
	}
	m.cosignBuf = ""
	typeCode("CODE2345")
	if len(done) != 1 || !consoleLinesContain(m.tabs[m.consoleIdx].lines, "tablet stays valid in the identities it hosts") {
		t.Fatal("\"it was me\" with the right leave code not handled")
	}
	m.choiceTrigger()
	if m.choice != nil {
		t.Fatal("question asked again after the answer")
	}

	left = []keystore.LeftNetwork{{DeviceID: id, Label: "tablet", At: time.Now().Add(-time.Hour)}}
	m.choiceTrigger()
	m.choice.pick(&m, 1)
	m.choice = nil
	if len(done) != 2 || m.removeStep != removeOutside || !strings.Contains(m.View(), "is not in the network of devices of this device: from here it cannot be destroyed") {
		t.Fatalf("lost or seized: step %v\n%s", m.removeStep, m.View())
	}
	m.inputBlockedUntil = time.Time{}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)
	if m.removeStep != removeSince {
		t.Fatalf("guide not followed by the time of the seizure: step %v", m.removeStep)
	}
}
