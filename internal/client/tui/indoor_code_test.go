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
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
)

// TestIndoorCodePrompts: in an indoor sync the device to confirm shows
// its code with what to do; the valid device asks the code of the device
// named in the sync and hands back what is typed, with no network
// password (the sync already has it); Esc hands back nothing.
func TestIndoorCodePrompts(t *testing.T) {
	m := newModel(TUIParams{MyAddr: "a.onion"})
	ch := make(chan indoorPromptMsg)
	m.indoorPrompts = ch
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = next.(model)

	next, _ = m.Update(indoorPromptMsg{show: "ABCDEFGH"})
	m = next.(model)
	view := m.View()
	if !strings.Contains(view, "ABCDEFGH") || !strings.Contains(view, "the one already valid") {
		t.Fatalf("code not shown with its instruction:\n%s", view)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !next.(model).inputBlocked() || next.(model).confirmShow == nil {
		t.Fatal("a key right after the code opened was not dropped")
	}
	m = next.(model)
	m.inputBlockedUntil = time.Time{} // the block's second is over
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)

	ask := &indoorAsk{label: "alice2-device", reply: make(chan string, 1)}
	next, _ = m.Update(indoorPromptMsg{ask: ask})
	m = next.(model)
	if !strings.Contains(m.View(), "Confirmation code shown on the screen of alice2-device:") {
		t.Fatalf("code not asked:\n%s", m.View())
	}
	for _, r := range "JKFQDYYB" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)
	if got := <-ask.reply; got != "JKFQDYYB" {
		t.Fatalf("reply %q", got)
	}
	if m.pwdMode != 0 {
		t.Fatal("network password asked again")
	}

	ask = &indoorAsk{label: "alice2-device", reply: make(chan string, 1)}
	next, _ = m.Update(indoorPromptMsg{ask: ask})
	m = next.(model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(model)
	if got := <-ask.reply; got != "" {
		t.Fatalf("Esc replied %q", got)
	}

	next, _ = m.Update(indoorSyncDoneMsg{outcome: devicenet.IndoorOutcome{Result: devicenet.IndoorConfirmedPeer, Label: "alice2-device"}})
	m = next.(model)
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "alice2-device confirmed with its code") {
		t.Fatal("outcome not in Console")
	}
}

// TestVerifyShowsFingerprints: /sec-verify shows, after the safety
// number, the device fingerprints to compare out of band.
func TestVerifyShowsFingerprints(t *testing.T) {
	bob := testPub("bob")
	var asked []byte
	m := newModel(TUIParams{MyAddr: "a.onion", VerifyFingerprintLines: func(pub []byte, name string) []string {
		asked = pub
		return []string{"devices of " + name, "AAAA1111"}
	}})
	m.myIdentityPub = testPub("me")
	m.contacts = []ContactInfo{{Username: "bob", IdentityPub: bob}}
	m.cmdVerifySafety("bob")
	if !bytes.Equal(asked, bob) || !strings.Contains(m.verifySafetyPopupContent, "devices of bob\nAAAA1111") {
		t.Fatalf("fingerprints not shown:\n%s", m.verifySafetyPopupContent)
	}
}
