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

//go:build neutrino_agent

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keystoreShape is the size profile of a keystore file as anyone with
// the raw file sees it, no password needed.
type keystoreShape struct {
	slots        int
	wrappedKi    []int
	content      []int
	settingsSize int
}

func readKeystoreShape(t *testing.T, in *Instance) keystoreShape {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(in.Dir, "cfg", "neutrino", "keystore"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Slots []struct {
			WrappedKi []byte
			Content   []byte
		} `json:"slots"`
		Settings struct {
			Content []byte `json:"content"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("keystore file: %v", err)
	}
	s := keystoreShape{slots: len(f.Slots), settingsSize: len(f.Settings.Content)}
	for _, sl := range f.Slots {
		s.wrappedKi = append(s.wrappedKi, len(sl.WrappedKi))
		s.content = append(s.content, len(sl.Content))
	}
	if s.settingsSize == 0 {
		t.Fatal("keystore file without a settings section")
	}
	return s
}

// TestSettingsPersistAcrossRestart: a setting changed from the TUI is
// stored in the keystore's encrypted settings section, survives a
// restart, and is read by the decoy identity too; config.json keeps
// only the language.
func TestSettingsPersistAcrossRestart(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	data, err := os.ReadFile(filepath.Join(alice.Dir, "cfg", "neutrino", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"lang"`) {
		t.Fatalf("config.json without lang:\n%s", data)
	}
	for _, field := range []string{`"net"`, `"interface_lock_timeout"`, `"time_nuke_timeout"`, `"message_ttl"`, `"decoy_`} {
		if strings.Contains(string(data), field) {
			t.Fatalf("config.json holds %s in plaintext:\n%s", field, data)
		}
	}

	from := alice.LineCount("Console")
	alice.Send("/sec-lock-timeout 3s")
	alice.Wait("Console", `lock inactivity threshold set to 3s`, from, shortWait)

	alice.Restart()
	waitIdentity(t, alice, "alice", shortWait)
	waitLocked(t, alice, true, shortWait)

	setIdentityPassword(t, alice, identityPassword("alice")+"-duress")
	alice.Restart()
	waitIdentity(t, alice, decoyName(alice), shortWait)
	waitLocked(t, alice, true, shortWait)
}

// TestKeystoreFileShape: saving a setting and a nuke leave the file's
// visible shape consistent: same slot count, every wrapped key the same
// size, slot contents that only grow, a settings section of fixed size.
func TestKeystoreFileShape(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)

	before := readKeystoreShape(t, alice)
	for i, n := range before.wrappedKi {
		if n != before.wrappedKi[0] {
			t.Fatalf("slot %d wrapped key is %d bytes, slot 0 is %d", i, n, before.wrappedKi[0])
		}
	}

	from := alice.LineCount("Console")
	alice.Send("/sec-lock-timeout 1h")
	alice.Wait("Console", `lock inactivity threshold set to 1h`, from, shortWait)
	saved := readKeystoreShape(t, alice)
	if saved.settingsSize != before.settingsSize {
		t.Fatalf("settings section changed size after a save: %d -> %d", before.settingsSize, saved.settingsSize)
	}
	if saved.slots != before.slots {
		t.Fatalf("slot count changed after a settings save: %d -> %d", before.slots, saved.slots)
	}

	alice.SendEnding("/sec-nukex")
	waitIdentity(t, alice, decoyName(alice), longWait)
	after := readKeystoreShape(t, alice)
	if after.slots != saved.slots {
		t.Fatalf("slot count changed after /sec-nukex: %d -> %d", saved.slots, after.slots)
	}
	if after.settingsSize != saved.settingsSize {
		t.Fatalf("settings section changed size after /sec-nukex: %d -> %d", saved.settingsSize, after.settingsSize)
	}
	for i := range after.content {
		if after.wrappedKi[i] != saved.wrappedKi[i] {
			t.Fatalf("slot %d wrapped key changed size after /sec-nukex: %d -> %d", i, saved.wrappedKi[i], after.wrappedKi[i])
		}
		if after.content[i] < saved.content[i] {
			t.Fatalf("slot %d content shrank after /sec-nukex: %d -> %d", i, saved.content[i], after.content[i])
		}
	}
}

// TestCfgSettingsAndReset: /cfg-settings edits a parameter (a refused
// value is reported and not stored), the value survives a restart; the
// language, the first parameter, is written to config.json (ping_interval
// comes three rows below it, after the interface group's line caps); /cfg-reset,
// once confirmed, brings both back to their defaults.
func TestCfgSettingsAndReset(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	from := alice.LineCount("Console")
	alice.Send("/cfg-settings")
	alice.WaitScreen(`Advanced settings`, shortWait)
	alice.WaitScreen(`▸ lang\s+en\s`, shortWait)
	for range 3 { // room_max_lines, console_max_lines, ping_interval
		alice.Key("down")
	}
	alice.WaitScreen(`▸ ping_interval\s+1m\s`, shortWait)
	alice.Key("enter")
	alice.Key("backspace")
	alice.Key("backspace")
	alice.Type("2m")
	alice.Key("enter")
	alice.Wait("Console", `setting ping_interval set to 2m`, from, shortWait)

	alice.Key("enter")
	for range len("2m") {
		alice.Key("backspace")
	}
	alice.Type("0")
	alice.Key("enter")
	alice.Wait("Console", `setting ping_interval: invalid value`, from, shortWait)
	alice.Key("esc")
	alice.Key("esc")

	alice.Restart()
	alice.Send("/cfg-settings")
	for range 3 { // room_max_lines, console_max_lines, ping_interval
		alice.Key("down")
	}
	alice.WaitScreen(`▸ ping_interval\s+2m\s`, shortWait)
	for range 3 {
		alice.Key("up")
	}
	alice.WaitScreen(`▸ lang\s+en\s`, shortWait)
	from = alice.LineCount("Console")
	alice.Key("enter")
	alice.Key("backspace")
	alice.Key("backspace")
	alice.Type("it")
	alice.Key("enter")
	alice.Wait("Console", `setting lang set to it`, from, shortWait)
	cfgJSON := filepath.Join(alice.Dir, "cfg", "neutrino", "config.json")
	if data, err := os.ReadFile(cfgJSON); err != nil || !strings.Contains(string(data), `"lang": "it"`) {
		t.Fatalf("config.json after setting lang (err %v):\n%s", err, data)
	}
	alice.Key("esc")

	from = alice.LineCount("Console")
	alice.Send("/cfg-reset")
	alice.WaitScreen(`Reset every setting to its default value, language included\?`, shortWait)
	alice.Type("y")
	alice.Wait("Console", `every setting reset to its default value`, from, shortWait)
	data, err := os.ReadFile(cfgJSON)
	if err != nil || !strings.Contains(string(data), `"lang": "en"`) {
		t.Fatalf("config.json after /cfg-reset (err %v):\n%s", err, data)
	}

	alice.Restart()
	alice.Send("/cfg-settings")
	for range 3 { // room_max_lines, console_max_lines, ping_interval
		alice.Key("down")
	}
	alice.WaitScreen(`▸ ping_interval\s+1m\s`, shortWait)
	alice.Key("esc")
}
