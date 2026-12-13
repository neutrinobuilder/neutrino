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
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
)

// receivedFile is a received file, verified and decrypted, kept in RAM
// until the user answers its question: save or cancel. The list
// (model.receivedFiles) belongs to the application, never to a room or a
// connection: a network loss, a reconnection or closing the room leaves
// it untouched. While it is not empty no new file offer is shown.
type receivedFile struct {
	id   uint64
	name string
	from string
	data []byte
}

// receivedFileSavedMsg is the outcome of writing a received file to disk.
type receivedFileSavedMsg struct {
	id   uint64
	dest string
	err  error
}

// recvAskPrefix marks the key of a received file's question.
const recvAskPrefix = "recv:"

// addReceivedFile appends a verified file to the files waiting for an answer.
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
}

// clearReceivedFiles zeroes and drops every file still waiting, with its
// question.
func (m *model) clearReceivedFiles() {
	for _, rf := range m.receivedFiles {
		clear(rf.data)
		rf.data = nil
	}
	m.receivedFiles = nil
	m.recvAsking = false
	m.choicePending = slices.DeleteFunc(m.choicePending, func(c *choiceAsk) bool { return strings.HasPrefix(c.key, recvAskPrefix) })
	if m.choice != nil && strings.HasPrefix(m.choice.key, recvAskPrefix) {
		m.choice = nil
	}
}

// offerNextReceivedFile asks save or cancel for the oldest file waiting,
// one file at a time, only when no save flow is open.
func (m *model) offerNextReceivedFile() {
	if m.recvAsking || len(m.receivedFiles) == 0 || m.saveRenameMode || m.saveDirMode {
		return
	}
	m.recvAsking = true
	m.askReceivedFile(m.receivedFiles[0])
}

// askReceivedFile opens, before any other question, the mandatory
// question about rf: Save opens the save flow, Cancel discards it.
func (m *model) askReceivedFile(rf *receivedFile) {
	id := rf.id
	c := &choiceAsk{
		key:     recvAskPrefix + fmt.Sprint(id),
		text:    fmt.Sprintf(i18n.T("tui.recv_file_ask"), rf.name, rf.from, (len(rf.data)+1023)/1024),
		options: []string{i18n.T("tui.recv_file_save"), i18n.T("tui.recv_file_cancel")},
		noLater: true,
		pick: func(m *model, idx int) tea.Cmd {
			rf := m.receivedFileByID(id)
			if rf == nil {
				m.recvAsking = false
				m.offerNextReceivedFile()
				return nil
			}
			if idx == 0 {
				m.startSaveReceivedFile(rf)
				return nil
			}
			name := rf.name
			m.dropReceivedFile(id)
			m.appendToConsole(styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_discarded"), name)), false)
			m.recvAsking = false
			m.offerNextReceivedFile()
			return nil
		},
	}
	m.choicePending = append([]*choiceAsk{c}, m.choicePending...)
	m.choiceTrigger()
}

// reaskReceivedFile opens again the question about the file whose save
// flow was left with Esc or whose write failed.
func (m *model) reaskReceivedFile(id uint64) {
	if rf := m.receivedFileByID(id); rf != nil {
		m.askReceivedFile(rf)
		return
	}
	m.recvAsking = false
	m.offerNextReceivedFile()
}

// startSaveReceivedFile opens the save flow (name, then folder) for rf.
// Esc in it brings back the question about rf.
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
// leaves the list and the next one is asked, a failed one is asked again.
func (m *model) handleReceivedFileSaved(msg receivedFileSavedMsg) {
	if msg.err != nil {
		m.appendToConsole(styleErr.Render(fmt.Sprintf(i18n.T("tui.err_save_error"), msg.err.Error())), true)
		m.reaskReceivedFile(msg.id)
	} else {
		m.dropReceivedFile(msg.id)
		m.appendToConsole(styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_saved"), msg.dest)), false)
		m.recvAsking = false
		m.offerNextReceivedFile()
	}
	m.refreshViewport()
}
