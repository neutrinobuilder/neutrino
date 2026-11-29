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
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
)

// receivedFile is a received file, verified and decrypted, kept in RAM
// until it is saved or discarded. The list (model.receivedFiles) belongs
// to the application, never to a room or a connection: a network loss, a
// reconnection or closing the room leaves it untouched.
type receivedFile struct {
	id      uint64
	name    string
	from    string
	data    []byte
	offered bool // the save popup already opened by itself for this file
}

// receivedFileSavedMsg is the outcome of writing a received file to disk.
type receivedFileSavedMsg struct {
	id   uint64
	dest string
	err  error
}

// addReceivedFile appends a verified file to the list of files to save.
func (m *model) addReceivedFile(name, from string, data []byte) {
	m.receivedFileSeq++
	m.receivedFiles = append(m.receivedFiles, &receivedFile{id: m.receivedFileSeq, name: name, from: from, data: data})
}

// receivedFileByID returns the file with the given id, nil if no longer listed.
func (m *model) receivedFileByID(id uint64) *receivedFile {
	for _, rf := range m.receivedFiles {
		if rf.id == id {
			return rf
		}
	}
	return nil
}

// dropReceivedFile removes a file from the list and zeroes its content.
func (m *model) dropReceivedFile(id uint64) {
	for i, rf := range m.receivedFiles {
		if rf.id != id {
			continue
		}
		clear(rf.data)
		rf.data = nil
		m.receivedFiles = append(m.receivedFiles[:i], m.receivedFiles[i+1:]...)
		break
	}
	if m.receivedFileIdx >= len(m.receivedFiles) {
		m.receivedFileIdx = max(0, len(m.receivedFiles)-1)
	}
}

// clearReceivedFiles zeroes and drops every file still to save.
func (m *model) clearReceivedFiles() {
	for _, rf := range m.receivedFiles {
		clear(rf.data)
		rf.data = nil
	}
	m.receivedFiles = nil
	m.receivedFileIdx = 0
}

// offerNextReceivedFile opens the save popup by itself for the oldest file
// not yet offered, one file at a time, only when no save flow is open.
func (m *model) offerNextReceivedFile() {
	if m.saveRenameMode || m.saveDirMode {
		return
	}
	for _, rf := range m.receivedFiles {
		if !rf.offered {
			rf.offered = true
			m.startSaveReceivedFile(rf)
			return
		}
	}
}

// startSaveReceivedFile opens the save flow (name, then folder) for rf.
// Cancelling it leaves rf in the list.
func (m *model) startSaveReceivedFile(rf *receivedFile) {
	dir := startDirForFileBrowser()
	all, _ := listDir(dir) // unlikely error, empty list if it happens anyway
	m.saveFileDir = dir
	m.saveFileEntries = filterDirsOnly(all)
	m.saveFileIdx = 0
	m.saveRenameMode = true
	m.saveFileTabIdx = m.consoleIdx
	m.savePendingData = rf.data
	m.savePendingName = rf.name
	m.savePendingID = rf.id
	m.saveTitle = ""
}

// writeReceivedFileCmd writes a listed file to dir/name; the file leaves
// the list only once the write succeeded (receivedFileSavedMsg).
func writeReceivedFileCmd(id uint64, dir, name string, data []byte) tea.Cmd {
	return func() tea.Msg {
		dest := uniqueDestPath(dir, name)
		if err := os.WriteFile(dest, data, 0600); err != nil {
			return receivedFileSavedMsg{id: id, err: err}
		}
		return receivedFileSavedMsg{id: id, dest: dest}
	}
}

// handleReceivedFileSaved applies the outcome of a write: a saved file
// leaves the list, a failed one stays there to be saved again.
func (m *model) handleReceivedFileSaved(msg receivedFileSavedMsg) {
	if msg.err != nil {
		m.appendToConsole(styleErr.Render(fmt.Sprintf(i18n.T("tui.err_save_error"), msg.err.Error())), true)
	} else {
		m.dropReceivedFile(msg.id)
		m.appendToConsole(styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_saved"), msg.dest)), false)
	}
	m.offerNextReceivedFile()
	m.refreshViewport()
}

// updateReceivedFilesKey handles a key in the Files tab while files are
// waiting to be saved: ↑/↓ choose, Enter saves, Delete discards. Reports
// whether the key was handled.
func (m *model) updateReceivedFilesKey(msg tea.KeyMsg) bool {
	if len(m.receivedFiles) == 0 {
		return false
	}
	switch msg.Type {
	case tea.KeyUp:
		if m.receivedFileIdx > 0 {
			m.receivedFileIdx--
		}
	case tea.KeyDown:
		if m.receivedFileIdx < len(m.receivedFiles)-1 {
			m.receivedFileIdx++
		}
	case tea.KeyEnter:
		rf := m.receivedFiles[m.receivedFileIdx]
		rf.offered = true
		m.startSaveReceivedFile(rf)
	case tea.KeyDelete:
		rf := m.receivedFiles[m.receivedFileIdx]
		name := rf.name
		m.dropReceivedFile(rf.id)
		m.appendToConsole(styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_discarded"), name)), false)
	default:
		return false
	}
	return true
}

// renderReceivedFiles draws the files waiting to be saved at the top of the
// Files tab, the selected one marked, "" if there are none.
func (m model) renderReceivedFiles() string {
	if len(m.receivedFiles) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(i18n.T("tui.files_to_save_title"))
	sb.WriteString("\n")
	for i, rf := range m.receivedFiles {
		marker := "  "
		if i == m.receivedFileIdx {
			marker = "▶ "
		}
		sb.WriteString(marker + fmt.Sprintf(i18n.T("tui.files_to_save_row"), rf.name, rf.from, len(rf.data)/1024) + "\n")
	}
	sb.WriteString(styleMeta.Render(i18n.T("tui.files_to_save_hint")))
	sb.WriteString("\n\n")
	return sb.String()
}
