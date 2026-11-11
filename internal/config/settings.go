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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Marshal serializes cfg for the keystore's encrypted settings section.
// Lang is left out: it lives only in the plaintext config.json, the one
// value needed before any password is entered.
func Marshal(cfg Config) ([]byte, error) {
	cfg.Lang = ""
	return json.Marshal(cfg)
}

// Unmarshal parses an encrypted settings payload produced by Marshal on
// top of Default(), so a field missing from raw keeps its default. lang
// is the value read from the plaintext config.json.
func Unmarshal(raw []byte, lang string) (Config, error) {
	cfg := Default()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Default(), err
		}
	}
	if lang != "" {
		cfg.Lang = lang
	}
	return cfg, nil
}

// LoadLang reads the interface language from the plaintext config.json,
// the only setting kept outside the keystore. Returns the default
// language if the file is missing or unreadable.
func LoadLang(path string) string {
	cfg, err := Load(path)
	if err != nil {
		return Default().Lang
	}
	return cfg.Lang
}

const clearTemplate = `{
  # lang, interface language (wizard, TUI, CLI messages).
  # Valid values: "en", "it", "fr", "de", "es", "ro", "ru". Changing it here
  # (or with "neutrino lang <code>") takes effect on the next neutrino startup.
  # Default: "en".
  #
  # Every other setting is stored encrypted inside the keystore and is
  # changed from Neutrino itself, after login.
  "lang": %q
}
`

// SaveClear writes the plaintext config.json, containing only lang.
func SaveClear(path, lang string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, fmt.Appendf(nil, clearTemplate, lang), 0600)
}
