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

package tornode

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseBridgesPage(t *testing.T) {
	page := `<div id="bridgelines">obfs4 1.2.3.4:443 FP cert=a&amp;b iat-mode=0&#10;<br/>obfs4   5.6.7.8:80 FP2 cert=c&#43;d&#x2f;e iat-mode=0&#10;webtunnel 9.9.9.9:443 X</div>`
	got := parseBridgesPage(page, "obfs4")
	want := []string{"obfs4 1.2.3.4:443 FP cert=a&b iat-mode=0", "obfs4 5.6.7.8:80 FP2 cert=c+d/e iat-mode=0"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestMergeAndCountBridgeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tor_bridges")
	if CountBridgeLines(path) != 0 {
		t.Fatal("a missing file must count zero lines")
	}
	added, total, err := MergeBridgeLines(path, "obfs4 a\n\nobfs4 b\n")
	if err != nil || added != 2 || total != 2 {
		t.Fatalf("first merge: added=%d total=%d err=%v", added, total, err)
	}
	added, total, err = MergeBridgeLines(path, " obfs4 b \nwebtunnel c")
	if err != nil || added != 1 || total != 3 {
		t.Fatalf("second merge: added=%d total=%d err=%v", added, total, err)
	}
	if CountBridgeLines(path) != 3 {
		t.Errorf("count = %d, want 3", CountBridgeLines(path))
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, err %v", fi.Mode().Perm(), err)
	}
	empty := filepath.Join(t.TempDir(), "none")
	if _, _, err := MergeBridgeLines(empty, "\n \n"); err == nil {
		t.Error("merging no lines into an empty file must fail")
	}
}

// TestLoadBridgeFileDecodesEntities: a line saved still HTML-encoded is
// loaded decoded.
func TestLoadBridgeFileDecodesEntities(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tor_bridges")
	if err := os.WriteFile(path, []byte("obfs4 1.2.3.4:443 FP cert=a&#43;b iat-mode=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bc, err := LoadBridgeFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "obfs4 1.2.3.4:443 FP cert=a+b iat-mode=0"; len(bc.Lines) != 1 || bc.Lines[0] != want {
		t.Errorf("got %q, want %q", bc.Lines, want)
	}
}
