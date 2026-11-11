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

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
)

// /cnt-show-qr file formats, the values passed to TUIParams.IdentityQRFiles.
const (
	ShowQRFormatPNG = "png"
	ShowQRFormatPDF = "pdf"
	ShowQRFormatTXT = "txt"
)

// showQRFormats lists /cnt-show-qr's choices in picker order: index 0 is the
// animated fountain QR (no file), the others are file formats.
var showQRFormats = []string{"", ShowQRFormatPNG, ShowQRFormatPDF, ShowQRFormatTXT}

// SavedFile is one file to save: Suffix is appended to the base name the
// user confirms in the rename step.
type SavedFile struct {
	Suffix string
	Data   []byte
}

// startDirForIdentityQR is where the folder browser opens for saving an
// identity QR: the home directory, never the current directory, which
// could be the keystore's own.
func startDirForIdentityQR() string {
	if dir, err := os.UserHomeDir(); err == nil {
		return dir
	}
	return "/"
}

// cmdShowQRSaveFiles builds the identity QR in format and opens the
// rename + folder choice steps to save it (saveRenameMode/saveDirMode),
// with a title warning that the file reveals the identity.
func (m *model) cmdShowQRSaveFiles(format string) tea.Cmd {
	if m.identityQRFiles == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_show_qr_save_unavailable")))
	}
	files, err := m.identityQRFiles(format)
	if err != nil || len(files) == 0 {
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.err_show_qr_save_failed"), err)))
	}
	dir := startDirForIdentityQR()
	all, _ := listDir(dir) // unlikely error, empty list if it happens anyway
	m.saveFileDir = dir
	m.saveFileEntries = filterDirsOnly(all)
	m.saveFileIdx = 0
	m.saveRenameMode = true
	m.saveFileTabIdx = m.consoleIdx
	m.savePendingData = nil
	m.savePendingFiles = files
	m.savePendingName = "identity-qr-" + m.myUsername
	m.saveTitle = i18n.T("tui.show_qr_save_title")
	return nil
}

// saveFilesCmd writes every file in files into dir as name+Suffix (a
// numbered variant if a name is already taken, see uniqueDestPath) and
// reports every path written.
func saveFilesCmd(dir, name string, files []SavedFile, tabIdx, consoleIdx int) tea.Cmd {
	cmds := make([]tea.Cmd, len(files))
	for i, f := range files {
		cmds[i] = func() tea.Msg {
			dest, err := saveOneFile(dir, name, f)
			if err != nil {
				return localDisplayMsg{tabIdx: consoleIdx, text: styleErr.Render(fmt.Sprintf(i18n.T("tui.err_send_file_read"), err.Error())), isError: true}
			}
			return localDisplayMsg{tabIdx: tabIdx, text: styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_saved"), dest))}
		}
	}
	return tea.Sequence(cmds...)
}

// saveOneFile writes f into dir as name+Suffix, or a numbered variant if
// that name is already taken (uniqueDestPath), and returns the path.
func saveOneFile(dir, name string, f SavedFile) (string, error) {
	dest := uniqueDestPath(dir, name+f.Suffix)
	return dest, os.WriteFile(dest, f.Data, 0600)
}
