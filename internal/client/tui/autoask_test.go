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
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// TestAnswerKeysDistinct: every option gets its own letter, taken from
// its label, also when two labels start alike.
func TestAnswerKeysDistinct(t *testing.T) {
	keys := answerKeys([]string{"Chiudi la stanza", "Continua ad aspettare", "Cc"})
	if string(keys) != "co1" {
		t.Fatalf("keys %q, want \"co1\"", string(keys))
	}
}

// TestAutoAskBlocksKeyboard: a question that opens by itself blocks the
// keyboard for a second (keys dropped, answers hidden), restarted by each
// key pressed meanwhile, and afterwards
// Enter never answers it, only the letter of an option does.
func TestAutoAskBlocksKeyboard(t *testing.T) {
	m := receivedFilesModel()
	m.lastTermW, m.lastTermH = 120, 40
	nm, _ := m.Update(fileReadyToSaveMsg{fileName: "a.bin", from: "bob", data: []byte("AAAA")})
	got := nm.(model)
	if got.choice == nil || !got.inputBlocked() {
		t.Fatalf("question %v, blocked %v", got.choice, got.inputBlocked())
	}
	keys := answerKeys(got.choice.options)
	save, cancel := "("+string(keys[0])+")", "("+string(keys[1])+")"
	if v, _ := got.renderChoice(); strings.Contains(v, save) {
		t.Fatal("answers shown while the keyboard is blocked")
	}
	got.inputBlockedUntil = time.Now().Add(autoAskBlock / 10) // the block almost over
	nm, _ = got.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{keys[1]}})
	got = nm.(model)
	if got.choice == nil || len(got.receivedFiles) != 1 {
		t.Fatal("a key during the block answered the question")
	}
	if left := time.Until(got.inputBlockedUntil); left < autoAskBlock*9/10 {
		t.Fatalf("a key during the block did not restart it: %v left", left)
	}
	got.inputBlockedUntil = time.Time{}
	if v, _ := got.renderChoice(); !strings.Contains(v, save) || !strings.Contains(v, cancel) {
		t.Fatalf("answers not shown after the block:\n%s", v)
	}
	nm, _ = got.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got = nm.(model)
	if got.choice == nil || len(got.receivedFiles) != 1 {
		t.Fatal("Enter answered the question")
	}
	nm, _ = got.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{keys[1]}})
	got = nm.(model)
	if got.choice != nil || len(got.receivedFiles) != 0 {
		t.Fatal("the letter of Cancel did not answer")
	}
}

// TestFileOfferOpensBlocked: an incoming file offer opened on a key press
// takes the key as the block's first dropped key, never as an answer.
func TestFileOfferOpensBlocked(t *testing.T) {
	m := receivedFilesModel()
	m.incomingTransfers = map[string]*incomingFileTransfer{"t1": {transferID: "t1", fileName: "c.bin"}}
	m.pendingFileOffers = []string{"t1"}
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	got := nm.(model)
	if !got.fileOfferMode || !got.inputBlocked() {
		t.Fatalf("offer open %v, blocked %v", got.fileOfferMode, got.inputBlocked())
	}
}

// TestAutoAskHiddenUnderUserPopup: a question queued while a popup the
// user opened is on screen (the /dev-cosign picker) stays below it and
// takes no key; it blocks the keyboard only once it shows, when the
// user's popup closes.
func TestAutoAskHiddenUnderUserPopup(t *testing.T) {
	m := receivedFilesModel()
	m.cosignStep = cosignPick
	nm, _ := m.Update(fileReadyToSaveMsg{fileName: "a.bin", from: "bob", data: []byte("AAAA")})
	got := nm.(model)
	if got.choice == nil || got.inputBlocked() {
		t.Fatalf("question %v, blocked %v", got.choice, got.inputBlocked())
	}
	nm, _ = got.Update(tea.KeyMsg{Type: tea.KeyEsc})
	got = nm.(model)
	if got.cosignStep != cosignIdle {
		t.Fatal("the key meant for the user's popup was taken")
	}
	if !got.inputBlocked() {
		t.Fatal("the question shown once the popup closed did not block the keyboard")
	}
}
