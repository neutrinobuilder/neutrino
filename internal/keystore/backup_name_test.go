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

package keystore

import (
	"testing"
	"time"
)

func TestSanitizeBackupName(t *testing.T) {
	for in, want := range map[string]string{
		"alice":        "alice",
		"lavoro-2_x":   "lavoro-2_x",
		"Zoë":          "Zoë",
		"my name/../x": "my_name____x",
		"  ":           "_",
		"a.b":          "a_b",
	} {
		if got := SanitizeBackupName(in); got != want {
			t.Errorf("SanitizeBackupName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestBackupName: the proposed name is the username until a backup
// names the identity, then the last name used, each identity its own.
func TestBackupName(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	if got := a.BackupNameDefault(); got != "alice" {
		t.Fatalf("default name %q, want the username", got)
	}
	if err := a.SaveBackupName(pathA, "casa mia"); err != nil {
		t.Fatal(err)
	}
	reopened, ok, err := LoadAndUnlock(pathA, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("reopen: ok=%v err=%v", ok, err)
	}
	if got := reopened.BackupNameDefault(); got != "casa_mia" {
		t.Fatalf("name after a backup %q, want casa_mia", got)
	}
	decoy, ok, err := LoadAndUnlock(pathA, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("decoy: ok=%v err=%v", ok, err)
	}
	if got := decoy.BackupNameDefault(); got != "alice-decoy" {
		t.Fatalf("decoy's name %q, want its own", got)
	}
}

// TestBackupFileName: date and identity name only, no position of the
// device in its network.
func TestBackupFileName(t *testing.T) {
	d := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	if got := BackupFileName(d, "casa mia"); got != "neutrino-backup-20261208-casa_mia.bin" {
		t.Fatalf("got %q", got)
	}
}
