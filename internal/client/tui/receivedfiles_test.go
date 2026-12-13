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
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func receivedFilesModel() *model {
	return &model{tabs: []*roomTab{{isConsole: true}, {isFiles: true}}, consoleIdx: 0, active: 1}
}

// answerChoice picks option idx of the open question with its letter,
// after checking that Enter does not answer it.
func answerChoice(t *testing.T, m *model, idx int) {
	t.Helper()
	if m.choice == nil {
		t.Fatal("no question open")
	}
	if _, cmd := m.updateChoice(tea.KeyMsg{Type: tea.KeyEnter}); cmd != nil || m.choice == nil {
		t.Fatal("Enter answered the question")
	}
	key := answerKeys(m.choice.options)[idx]
	_, cmd := m.updateChoice(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
	if cmd != nil {
		cmd()
	}
}

// TestReceivedFileMandatoryQuestion: every received file opens, one at a
// time and in order of arrival, the question save or cancel; Esc does not
// close it; Cancel discards the file; Esc in the save flow brings the
// question back; while a file waits, no new offer is shown, and the held
// offer appears once every file has its answer.
func TestReceivedFileMandatoryQuestion(t *testing.T) {
	m := receivedFilesModel()
	m.incomingTransfers = map[string]*incomingFileTransfer{"t1": {transferID: "t1", fileName: "c.bin"}}
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	m.offerNextReceivedFile()
	m.addReceivedFile("b.bin", "carol", []byte("BBBB"))
	m.offerNextReceivedFile()
	m.pendingFileOffers = []string{"t1"}
	m.showNextFileOfferModal()
	if m.fileOfferMode {
		t.Fatal("offer shown while a received file waits for its answer")
	}
	if m.choice == nil || !strings.Contains(m.choice.text, "a.bin") || len(m.choicePending) != 0 {
		t.Fatalf("first question: %+v, %d queued", m.choice, len(m.choicePending))
	}
	m.updateChoice(tea.KeyMsg{Type: tea.KeyEsc})
	if m.choice == nil {
		t.Fatal("Esc closed the mandatory question")
	}

	data := m.receivedFiles[0].data
	answerChoice(t, m, 1)
	if len(m.receivedFiles) != 1 || m.receivedFiles[0].name != "b.bin" || string(data) != "\x00\x00\x00\x00" {
		t.Fatalf("Cancel: %d listed, content %q", len(m.receivedFiles), data)
	}
	if m.choice == nil || !strings.Contains(m.choice.text, "b.bin") {
		t.Fatalf("second question not opened: %+v", m.choice)
	}

	answerChoice(t, m, 0)
	if !m.saveRenameMode || m.savePendingName != "b.bin" {
		t.Fatalf("Save: rename=%v name=%q", m.saveRenameMode, m.savePendingName)
	}
	m.updateSaveRename(tea.KeyMsg{Type: tea.KeyEsc})
	if m.saveRenameMode || m.choice == nil || !strings.Contains(m.choice.text, "b.bin") {
		t.Fatalf("Esc in the save flow: rename=%v question=%+v", m.saveRenameMode, m.choice)
	}

	answerChoice(t, m, 0)
	dir := t.TempDir()
	m.updateSaveRename(tea.KeyMsg{Type: tea.KeyEnter})
	m.saveFileDir, m.saveFileIdx = dir, 0
	_, cmd := m.updateSaveDir(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("Enter in the folder step: no write command")
	}
	m.handleReceivedFileSaved(cmd().(receivedFileSavedMsg))
	if got, err := os.ReadFile(filepath.Join(dir, "b.bin")); err != nil || string(got) != "BBBB" {
		t.Fatalf("b.bin written: %q, %v", got, err)
	}
	if len(m.receivedFiles) != 0 || m.choice != nil || m.recvAsking {
		t.Fatalf("after the last answer: %d listed, question %+v", len(m.receivedFiles), m.choice)
	}
	m.showNextFileOfferModal()
	if !m.fileOfferMode || m.fileOfferTransferID != "t1" {
		t.Fatal("held offer not shown after the last answer")
	}
}

// TestReceivedFileWriteFailureAsksAgain: a failed write keeps the file and
// asks again.
func TestReceivedFileWriteFailureAsksAgain(t *testing.T) {
	m := receivedFilesModel()
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	m.offerNextReceivedFile()
	answerChoice(t, m, 0)
	m.saveRenameMode = false
	cmd := writeReceivedFileCmd(m.receivedFiles[0].id, filepath.Join(t.TempDir(), "missing"), "a.bin", m.receivedFiles[0].data)
	m.handleReceivedFileSaved(cmd().(receivedFileSavedMsg))
	if len(m.receivedFiles) != 1 || m.choice == nil || !strings.Contains(m.choice.text, "a.bin") {
		t.Fatalf("after a failed write: %d listed, question %+v", len(m.receivedFiles), m.choice)
	}
}

// TestClearReceivedFilesDropsQuestion: clearing the files (nuke, logout)
// also closes their question.
func TestClearReceivedFilesDropsQuestion(t *testing.T) {
	m := receivedFilesModel()
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	m.offerNextReceivedFile()
	m.clearReceivedFiles()
	if m.choice != nil || m.recvAsking || len(m.receivedFiles) != 0 {
		t.Fatalf("after clear: question %+v, asking %v", m.choice, m.recvAsking)
	}
}

// TestFilesTabIndicator: the File tab carries a red dot while a received
// file waits to be saved, none once the list is empty.
func TestFilesTabIndicator(t *testing.T) {
	m := receivedFilesModel()
	m.tabs[1].name = "File"
	styleWarnDot := styleErr
	if got := m.renderTabLabel(1, styleWarnDot); strings.Contains(got, "●") {
		t.Fatalf("dot with no file to save: %q", got)
	}
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	if got := m.renderTabLabel(1, styleWarnDot); !strings.Contains(got, "●") {
		t.Fatalf("no dot with a file to save: %q", got)
	}
	m.dropReceivedFile(m.receivedFiles[0].id)
	if got := m.renderTabLabel(1, styleWarnDot); strings.Contains(got, "●") {
		t.Fatalf("dot still there after the list emptied: %q", got)
	}
}
