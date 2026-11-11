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

// TestHandleInputShowQREntersFormatChoice verifies "/cnt-show-qr" only opens
// the format picker, with the animated QR preselected.
func TestHandleInputShowQREntersFormatChoice(t *testing.T) {
	m := &model{}
	cmd := m.handleInput("/cnt-show-qr")
	if !m.showQRFormatMode {
		t.Fatal("expected showQRFormatMode to be true")
	}
	if m.showQRFormatIdx != 0 {
		t.Fatalf("expected default idx 0 (animated), got %d", m.showQRFormatIdx)
	}
	if cmd != nil {
		t.Fatal("expected a nil cmd while only opening the picker")
	}
}

// TestShowQRFormatEnterDefaultShowsAnimated verifies confirming the
// default choice goes through cmdShowQR and never builds files.
func TestShowQRFormatEnterDefaultShowsAnimated(t *testing.T) {
	built := false
	m := model{
		showQRFormatMode: true,
		myUsername:       "alice",
		myIdentityPub:    []byte("identity-pub-bytes"),
		identityQRFiles: func(string) ([]SavedFile, error) {
			built = true
			return nil, nil
		},
	}
	newModel, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	fm := newModel.(model)
	if fm.showQRFormatMode {
		t.Fatal("expected showQRFormatMode to be cleared")
	}
	if built {
		t.Fatal("expected no file to be built for the animated choice")
	}
	if cmd == nil || !fm.qrShowActive {
		t.Fatal("expected the animated QR to start")
	}
	if fm.qrShowDeadline.IsZero() {
		t.Fatal("expected a closing deadline for the animated QR")
	}
}

// TestShowQRFormatPNGOpensSaveFlow verifies the PNG choice builds the
// files in memory and opens the rename + folder steps from the home
// directory, with the warning title, writing nothing yet.
func TestShowQRFormatPNGOpensSaveFlow(t *testing.T) {
	var gotFormat string
	m := model{
		showQRFormatMode: true,
		myUsername:       "alice",
		identityQRFiles: func(format string) ([]SavedFile, error) {
			gotFormat = format
			return []SavedFile{{Suffix: "-part1.png", Data: []byte("a")}, {Suffix: "-part2.png", Data: []byte("b")}}, nil
		},
	}
	moved, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	newModel, _ := moved.(model).Update(tea.KeyMsg{Type: tea.KeyEnter})
	fm := newModel.(model)
	if gotFormat != ShowQRFormatPNG {
		t.Fatalf("expected format %q, got %q", ShowQRFormatPNG, gotFormat)
	}
	if !fm.saveRenameMode || len(fm.savePendingFiles) != 2 {
		t.Fatalf("expected the rename step with 2 pending files, got rename=%v files=%d", fm.saveRenameMode, len(fm.savePendingFiles))
	}
	if home, err := os.UserHomeDir(); err == nil && fm.saveFileDir != home {
		t.Fatalf("expected the browser to start from %q, got %q", home, fm.saveFileDir)
	}
	if fm.savePendingName != "identity-qr-alice" || fm.saveTitle == "" {
		t.Fatalf("unexpected name %q / title %q", fm.savePendingName, fm.saveTitle)
	}
}

// TestShowQRFormatUpWraps verifies Up from the first choice moves to the
// last one (TXT).
func TestShowQRFormatUpWraps(t *testing.T) {
	m := model{showQRFormatMode: true}
	moved, _ := m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if got := moved.(model).showQRFormatIdx; got != len(showQRFormats)-1 {
		t.Fatalf("expected idx %d, got %d", len(showQRFormats)-1, got)
	}
}

// TestShowQRFormatEscCancels verifies Esc cancels without building files.
func TestShowQRFormatEscCancels(t *testing.T) {
	built := false
	m := model{
		showQRFormatMode: true,
		identityQRFiles:  func(string) ([]SavedFile, error) { built = true; return nil, nil },
	}
	newModel, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	fm := newModel.(model)
	if fm.showQRFormatMode {
		t.Fatal("expected showQRFormatMode to be cleared")
	}
	if cmd != nil {
		t.Fatal("expected a nil cmd on Esc")
	}
	if built {
		t.Fatal("expected no file to be built on cancel")
	}
}

// TestSaveOneFileWritesNameAndSuffix verifies each pending file is written
// as name+Suffix into the chosen folder, and a taken name gets a numbered
// variant instead of being overwritten.
func TestSaveOneFileWritesNameAndSuffix(t *testing.T) {
	dir := t.TempDir()
	files := []SavedFile{{Suffix: "-part1.png", Data: []byte("one")}, {Suffix: ".pdf", Data: []byte("two")}}
	for _, f := range files {
		if _, err := saveOneFile(dir, "identity-qr-bob", f); err != nil {
			t.Fatal(err)
		}
	}
	if again, err := saveOneFile(dir, "identity-qr-bob", files[0]); err != nil || filepath.Base(again) == "identity-qr-bob-part1.png" {
		t.Fatalf("expected a numbered variant for a taken name, got %q (err %v)", again, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, "identity-qr-bob"+f.Suffix))
		if err != nil || string(data) != string(f.Data) {
			t.Fatalf("%s: got %q (err %v), want %q", f.Suffix, data, err, f.Data)
		}
	}
}
