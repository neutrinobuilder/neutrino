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

// TestReceivedFilesKeptUntilSaved: a second file completed while the first
// one's save popup is open waits its turn instead of replacing it;
// cancelling keeps a file in the list and opens the next; Enter in the
// Files tab reopens a cancelled one; a file leaves the list only once
// written; Delete discards it.
func TestReceivedFilesKeptUntilSaved(t *testing.T) {
	m := receivedFilesModel()
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	m.offerNextReceivedFile()
	m.addReceivedFile("b.bin", "carol", []byte("BBBB"))
	m.offerNextReceivedFile()
	if !m.saveRenameMode || m.savePendingName != "a.bin" || len(m.receivedFiles) != 2 {
		t.Fatalf("first popup: rename=%v name=%q listed=%d", m.saveRenameMode, m.savePendingName, len(m.receivedFiles))
	}

	m.updateSaveRename(tea.KeyMsg{Type: tea.KeyEsc})
	if len(m.receivedFiles) != 2 || !m.saveRenameMode || m.savePendingName != "b.bin" {
		t.Fatalf("after Esc: listed=%d rename=%v name=%q, want both kept and b.bin offered", len(m.receivedFiles), m.saveRenameMode, m.savePendingName)
	}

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
	if len(m.receivedFiles) != 1 || m.receivedFiles[0].name != "a.bin" {
		t.Fatalf("after saving b.bin: %d listed", len(m.receivedFiles))
	}
	if m.saveRenameMode || m.saveDirMode {
		t.Fatal("a.bin was already offered once: no popup must open by itself")
	}

	if !m.updateReceivedFilesKey(tea.KeyMsg{Type: tea.KeyEnter}) || !m.saveRenameMode || m.savePendingName != "a.bin" {
		t.Fatalf("Enter in the Files tab: rename=%v name=%q", m.saveRenameMode, m.savePendingName)
	}
	m.updateSaveRename(tea.KeyMsg{Type: tea.KeyEsc})

	data := m.receivedFiles[0].data
	if !m.updateReceivedFilesKey(tea.KeyMsg{Type: tea.KeyDelete}) || len(m.receivedFiles) != 0 {
		t.Fatalf("Delete: %d still listed", len(m.receivedFiles))
	}
	if string(data) != "\x00\x00\x00\x00" {
		t.Fatalf("discarded content not zeroed: %q", data)
	}
}

// TestReceivedFileWriteFailureKeepsIt: a failed write leaves the file in
// the list.
func TestReceivedFileWriteFailureKeepsIt(t *testing.T) {
	m := receivedFilesModel()
	m.addReceivedFile("a.bin", "bob", []byte("AAAA"))
	cmd := writeReceivedFileCmd(m.receivedFiles[0].id, filepath.Join(t.TempDir(), "missing"), "a.bin", m.receivedFiles[0].data)
	m.handleReceivedFileSaved(cmd().(receivedFileSavedMsg))
	if len(m.receivedFiles) != 1 {
		t.Fatalf("after a failed write: %d listed, want 1", len(m.receivedFiles))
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
