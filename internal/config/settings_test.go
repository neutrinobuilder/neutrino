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

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMarshalUnmarshalRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Lang = "it"
	cfg.Net = "i2p"
	cfg.TimeNukeTimeout = "15m"
	raw, err := Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(raw), `"lang":"it"`) {
		t.Fatalf("lang must not be stored in the encrypted settings: %s", raw)
	}
	got, err := Unmarshal(raw, "ru")
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Net != "i2p" || got.TimeNukeTimeout != "15m" || got.Lang != "ru" {
		t.Fatalf("round trip mismatch: net=%q time_nuke=%q lang=%q", got.Net, got.TimeNukeTimeout, got.Lang)
	}
}

func TestUnmarshalMissingFieldsKeepDefaults(t *testing.T) {
	got, err := Unmarshal([]byte(`{"net":"i2p"}`), "")
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	def := Default()
	if got.MessageTTL != def.MessageTTL || got.Lang != def.Lang {
		t.Fatalf("missing fields should keep defaults: message_ttl=%q lang=%q", got.MessageTTL, got.Lang)
	}
}

func TestSaveClearHoldsOnlyLang(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := SaveClear(path, "de"); err != nil {
		t.Fatalf("SaveClear: %v", err)
	}
	if got := LoadLang(path); got != "de" {
		t.Fatalf("LoadLang = %q, want de", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, field := range []string{`"net"`, `"time_nuke_timeout"`, `"interface_lock_timeout"`, `"decoy_`} {
		if strings.Contains(string(data), field) {
			t.Fatalf("plaintext config.json must hold only lang, found %s", field)
		}
	}
}

func TestLoadLangMissingFileIsDefault(t *testing.T) {
	if got := LoadLang(filepath.Join(t.TempDir(), "missing.json")); got != Default().Lang {
		t.Fatalf("LoadLang = %q, want default %q", got, Default().Lang)
	}
}
