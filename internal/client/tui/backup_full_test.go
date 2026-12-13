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
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// TestSecBackupOffersFullBackup: after the 24 words /sec-backup offers the
// full backup; 1 asks the device network password and opens the save
// steps with the encrypted file, 2 shows it as an animated QR, any other
// key skips it.
func TestSecBackupOffersFullBackup(t *testing.T) {
	words := strings.Fields(strings.Repeat("abandon ", 24))
	for _, tc := range []struct {
		key    string
		wantQR bool
		skip   bool
	}{{"1", false, false}, {"2", true, false}, {"x", false, true}} {
		var gotPwd, savedName string
		var gotQR bool
		m := newModel(TUIParams{
			BackupNameDefault: func() string { return "alice" },
			SaveBackupName:    func(name string) error { savedName = name; return nil },
			CheckPassword:     func(c string) bool { return c == "pw" },
			GetBackupMnemonic: func() ([]string, error) { return words, nil },
			BackupExport: func(netPassword string, qr bool) ([]byte, string, error) {
				gotPwd, gotQR = netPassword, qr
				return []byte("backup-data"), "", nil
			},
		})
		update := func(msg tea.Msg) {
			nm, _ := m.Update(msg)
			m = nm.(model)
		}
		m.cmdBackup()
		for _, r := range "pw" {
			update(runes(string(r)))
		}
		update(tea.KeyMsg{Type: tea.KeyEnter})
		if !m.backupMode {
			t.Fatalf("%s: words not shown", tc.key)
		}
		update(runes("z")) // closes the words
		if !m.backupChoiceMode {
			t.Fatalf("%s: full backup not offered", tc.key)
		}
		update(runes(tc.key))
		if tc.skip {
			if m.pwdMode != 0 || m.backupChoiceMode {
				t.Fatalf("%s: not skipped", tc.key)
			}
			continue
		}
		if m.pwdMode != 11 {
			t.Fatalf("%s: network password not asked (pwdMode %d)", tc.key, m.pwdMode)
		}
		for _, r := range "net" {
			update(runes(string(r)))
		}
		update(tea.KeyMsg{Type: tea.KeyEnter})
		if gotPwd != "net" || gotQR != tc.wantQR {
			t.Fatalf("%s: export called with %q qr=%v", tc.key, gotPwd, gotQR)
		}
		if tc.wantQR && !m.qrShowActive {
			t.Fatalf("%s: animated QR not shown", tc.key)
		}
		if tc.wantQR {
			continue
		}
		if !m.saveRenameMode || string(m.savePendingData) != "backup-data" || m.savePendingName != "alice" {
			t.Fatalf("%s: identity name not asked (rename %v, name %q)", tc.key, m.saveRenameMode, m.savePendingName)
		}
		for range "alice" {
			update(tea.KeyMsg{Type: tea.KeyBackspace})
		}
		update(runes("casa"))
		update(tea.KeyMsg{Type: tea.KeySpace})
		update(runes("mia"))
		update(tea.KeyMsg{Type: tea.KeyEnter})
		want := "neutrino-backup-" + time.Now().Format("20060102") + "-casa_mia.bin"
		if !m.saveDirMode || m.savePendingName != want {
			t.Fatalf("%s: file name %q, want %q", tc.key, m.savePendingName, want)
		}
		dir := t.TempDir()
		m.saveFileDir, m.saveFileIdx = dir, 0
		nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = nm.(model)
		if cmd == nil {
			t.Fatalf("%s: file not written", tc.key)
		}
		cmd()
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Fatalf("%s: %v", tc.key, err)
		}
		if savedName != "casa_mia" {
			t.Fatalf("%s: name recorded %q, want casa_mia", tc.key, savedName)
		}
	}
}

// TestSecretRevealTab: Tab shows the password being typed in clear and
// hides it again; the next field starts hidden. Same in the interface
// lock.
func TestSecretRevealTab(t *testing.T) {
	m := newModel(TUIParams{CheckPassword: func(c string) bool { return c == "pw" }, GetBackupMnemonic: func() ([]string, error) { return nil, nil }})
	update := func(msg tea.Msg) {
		nm, _ := m.Update(msg)
		m = nm.(model)
	}
	update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.cmdBackup()
	update(runes("secret"))
	if v := m.View(); strings.Contains(v, "secret") || !strings.Contains(v, "******") {
		t.Fatalf("password not hidden:\n%s", v)
	}
	update(tea.KeyMsg{Type: tea.KeyTab})
	if !strings.Contains(m.View(), "secret") {
		t.Fatal("Tab did not show the password")
	}
	update(tea.KeyMsg{Type: tea.KeyTab})
	if strings.Contains(m.View(), "secret") {
		t.Fatal("second Tab did not hide it")
	}
	update(tea.KeyMsg{Type: tea.KeyTab})
	update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.secretReveal {
		t.Fatal("the next field must start hidden")
	}

	m.interfaceLocked = true
	update(runes("pin42"))
	update(tea.KeyMsg{Type: tea.KeyTab})
	if !strings.Contains(m.renderInterfaceLock(), "pin42") {
		t.Fatal("Tab did not show the unlock secret")
	}
}
