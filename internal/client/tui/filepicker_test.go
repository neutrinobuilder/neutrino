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
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func newFilePicker(t *testing.T, dir string, picked *[]string) filePickerModel {
	t.Helper()
	entries, err := listDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return filePickerModel{m: model{qrFileMode: true, qrFileDir: dir, qrFileEntries: entries, filePicked: picked}}
}

// TestFilePickerReturnsChoice: on its own, the browser opens a folder,
// returns the file confirmed with Enter, or those toggled with Space,
// and returns none on Esc; each ends the program.
func TestFilePickerReturnsChoice(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"sub/a.png", "sub/b.png"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	send := func(p filePickerModel, k tea.KeyMsg) (filePickerModel, tea.Cmd) {
		next, cmd := p.Update(k)
		return next.(filePickerModel), cmd
	}

	var picked []string
	p := newFilePicker(t, dir, &picked)
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyEnter})
	if p.m.qrFileDir != filepath.Join(dir, "sub") {
		t.Fatalf("Enter on a folder: dir = %s", p.m.qrFileDir)
	}
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyDown})
	_, cmd := send(p, tea.KeyMsg{Type: tea.KeyEnter})
	if len(picked) != 1 || picked[0] != filepath.Join(dir, "sub", "b.png") || cmd == nil {
		t.Fatalf("Enter on a file: picked %v, quit cmd %v", picked, cmd != nil)
	}

	picked = nil
	p = newFilePicker(t, filepath.Join(dir, "sub"), &picked)
	p, _ = send(p, tea.KeyMsg{Type: tea.KeySpace})
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyDown})
	p, _ = send(p, tea.KeyMsg{Type: tea.KeySpace})
	send(p, tea.KeyMsg{Type: tea.KeyEnter})
	if len(picked) != 2 {
		t.Fatalf("Space+Enter: picked %v, want both files", picked)
	}

	picked = nil
	p = newFilePicker(t, dir, &picked)
	_, cmd = send(p, tea.KeyMsg{Type: tea.KeyEsc})
	if picked != nil || cmd == nil {
		t.Fatalf("Esc: picked %v, quit cmd %v", picked, cmd != nil)
	}
}

// TestSavePickerReturnsChoice: on their own, the rename and folder steps
// return the edited name and the folder confirmed with "save here"; Esc
// at either step returns nothing. Each ends the program.
func TestSavePickerReturnsChoice(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	newPicker := func(picked *SaveLocation) savePickerModel {
		entries, _ := listDir(dir)
		return savePickerModel{m: model{saveRenameMode: true, savePendingName: "doc.pdf", saveFileDir: dir, saveFileEntries: filterDirsOnly(entries), savePicked: picked}}
	}
	send := func(p savePickerModel, k tea.KeyMsg) (savePickerModel, tea.Cmd) {
		next, cmd := p.Update(k)
		return next.(savePickerModel), cmd
	}

	var picked SaveLocation
	p := newPicker(&picked)
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyBackspace})
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyEnter})
	if !p.m.saveDirMode {
		t.Fatal("Enter on the name did not move to the folder step")
	}
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyDown})
	p, _ = send(p, tea.KeyMsg{Type: tea.KeyEnter})
	_, cmd := send(p, tea.KeyMsg{Type: tea.KeyEnter})
	if picked.Dir != filepath.Join(dir, "sub") || picked.Name != "doc.pdx" || cmd == nil {
		t.Fatalf("picked %+v, quit cmd %v", picked, cmd != nil)
	}

	for _, steps := range [][]tea.KeyMsg{{{Type: tea.KeyEsc}}, {{Type: tea.KeyEnter}, {Type: tea.KeyEsc}}} {
		picked = SaveLocation{}
		p = newPicker(&picked)
		for _, k := range steps {
			p, cmd = send(p, k)
		}
		if picked.Dir != "" || cmd == nil {
			t.Fatalf("Esc: picked %+v, quit cmd %v", picked, cmd != nil)
		}
	}
}
