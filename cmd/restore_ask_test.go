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

package main

import (
	"bufio"
	"path/filepath"
	"strings"
	"testing"

	"neutrino/internal/keystore"
)

// feedStdin replaces standard input with input for the test.
func feedStdin(t *testing.T, input string) {
	t.Helper()
	saved, savedEOF := stdinReader, stdinEOF
	stdinReader = bufio.NewReader(strings.NewReader(input))
	stdinEOF = false
	t.Cleanup(func() { stdinReader, stdinEOF = saved, savedEOF })
}

// TestAskMnemonicAsksAgain: too few words, then 24 words that are not a
// valid mnemonic, ask again instead of exiting; valid words are returned.
func TestAskMnemonicAsksAgain(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invalid := strings.Repeat("abandon ", 24)
	feedStdin(t, "one two\n"+invalid+"\n"+strings.Join(words, " ")+"\n")
	got := askMnemonic()
	if strings.Join(got, " ") != strings.Join(words, " ") {
		t.Fatalf("words %q, want %q", got, words)
	}
}

// TestAskBackupSourceIdentityOnly: no backup chosen and an empty name
// ask the name again; the identity is restored from the words.
func TestAskBackupSourceIdentityOnly(t *testing.T) {
	src, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := src.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	feedStdin(t, "\n\nalice\n")
	ks := askBackupSource(words)
	if ks == nil || ks.Username != "alice" {
		t.Fatalf("restored %+v", ks)
	}
}

// TestRestoreOriginGone: after a restore with the file and "Yes, another
// device is left", Neutrino asks whether the device the backup came from
// still exists; "No" asks no network password and the device stays out
// of the sibling network, to confirm.
func TestRestoreOriginGone(t *testing.T) {
	src, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	src.SetDeviceLabel("workstation")
	duress, err := keystore.New("decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := keystore.CreateFile(filepath.Join(t.TempDir(), "ks"), "pf", "pi", "pd", "net-secret", src, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := u.NewInvite("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	data, err := u.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	words, _ := u.Identity.Mnemonic()
	ks, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	feedStdin(t, "1\n2\n")
	stillHave, joined := askRestoreDevices(ks, true)
	if !stillHave || joined {
		t.Fatalf("stillHave %v joined %v, want true false", stillHave, joined)
	}
	if ks.ModelRestoreAsk {
		t.Fatal("restore with a device left marked as all lost")
	}
	if err := ks.OpenBackupInvite("net-secret"); err != nil {
		t.Fatal("the invitation was consumed although no password was asked")
	}
}
