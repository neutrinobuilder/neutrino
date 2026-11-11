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

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// filePickerModel runs the /cnt-read-qrcode filesystem browser on its
// own, with no session behind it.
type filePickerModel struct {
	m model
}

func (p filePickerModel) Init() tea.Cmd { return nil }

func (p filePickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		p.m.lastTermW, p.m.lastTermH = msg.Width, msg.Height
	case tea.KeyMsg:
		next, cmd := p.m.updateQRFileBrowser(msg)
		p.m = next
		return p, cmd
	}
	return p, nil
}

func (p filePickerModel) View() string {
	if !p.m.qrFileMode {
		return ""
	}
	w, h := p.m.lastTermW, p.m.lastTermH
	if w == 0 {
		w = 80
	}
	if h == 0 {
		h = 24
	}
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, p.m.renderBoxPopup(p.m.renderQRFileBrowser()))
}

// PickFiles shows the filesystem browser of /cnt-read-qrcode starting at
// startDir (the home directory when empty) and returns the files
// confirmed with Enter: the one selected, or those toggled with Space.
// Esc returns none.
func PickFiles(startDir string) ([]string, error) {
	if startDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			startDir = home
		} else {
			startDir = "/"
		}
	}
	entries, err := listDir(startDir)
	if err != nil {
		return nil, err
	}
	var picked []string
	p := filePickerModel{m: model{
		qrFileMode:    true,
		qrFileDir:     startDir,
		qrFileEntries: entries,
		filePicked:    &picked,
	}}
	if _, err := tea.NewProgram(p, tea.WithAltScreen()).Run(); err != nil {
		return nil, err
	}
	return picked, nil
}

// SaveLocation is where PickSaveLocation's user chose to save a file.
type SaveLocation struct {
	Dir, Name string
}

// savePickerModel runs the rename and folder steps of saving a received
// file on their own, with no session behind them.
type savePickerModel struct {
	m model
}

func (p savePickerModel) Init() tea.Cmd { return nil }

func (p savePickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		p.m.lastTermW, p.m.lastTermH = msg.Width, msg.Height
	case tea.KeyMsg:
		var cmd tea.Cmd
		switch {
		case p.m.saveRenameMode:
			p.m, cmd = p.m.updateSaveRename(msg)
		case p.m.saveDirMode:
			p.m, cmd = p.m.updateSaveDir(msg)
		}
		return p, cmd
	}
	return p, nil
}

func (p savePickerModel) View() string {
	var content string
	switch {
	case p.m.saveRenameMode:
		content = p.m.renderSaveRenamePopup()
	case p.m.saveDirMode:
		content = p.m.renderSaveDirBrowser()
	default:
		return ""
	}
	w, h := p.m.lastTermW, p.m.lastTermH
	if w == 0 {
		w = 80
	}
	if h == 0 {
		h = 24
	}
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, p.m.renderBoxPopup(content))
}

// PickSaveLocation shows the steps the TUI uses to save a received file:
// the proposed name, editable, then a folder browser starting at
// startDir (the home directory when empty). ok is false when the user
// cancelled with Esc.
func PickSaveLocation(title, proposedName, startDir string) (loc SaveLocation, ok bool, err error) {
	if startDir == "" {
		startDir = startDirForIdentityQR()
	}
	entries, err := listDir(startDir)
	if err != nil {
		return SaveLocation{}, false, err
	}
	var picked SaveLocation
	p := savePickerModel{m: model{
		saveRenameMode:  true,
		saveTitle:       title,
		savePendingName: proposedName,
		saveFileDir:     startDir,
		saveFileEntries: filterDirsOnly(entries),
		savePicked:      &picked,
	}}
	if _, err := tea.NewProgram(p, tea.WithAltScreen()).Run(); err != nil {
		return SaveLocation{}, false, err
	}
	return picked, picked.Dir != "", nil
}

// UniqueDestPath returns dir/name, or the same name with a numeric
// suffix when that file already exists, the rule the TUI uses to save a
// received file without overwriting one.
func UniqueDestPath(dir, name string) string {
	return uniqueDestPath(dir, name)
}
