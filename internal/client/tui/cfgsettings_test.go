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
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

// cfgSettingsModel returns a model whose settings live in *cfg, with
// the /cfg-settings popup open.
func cfgSettingsModel(t *testing.T, cfg *config.Config) *model {
	t.Helper()
	m := &model{
		lastTermW:    100,
		lastTermH:    30,
		settingsFn:   func() config.Config { return *cfg },
		setSettingFn: func(name, value string) error { return cfg.SetParam(name, value) },
		resetSettingsFn: func() error {
			*cfg = config.Default()
			return nil
		},
	}
	if cmd := m.cmdCfgSettings(); cmd != nil || !m.cfgSettingsMode {
		t.Fatal("/cfg-settings did not open")
	}
	return m
}

func keyOf(t tea.KeyType) tea.KeyMsg { return tea.KeyMsg{Type: t} }

func runes(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

// selectParam moves the selection down to the parameter called name.
func selectParam(t *testing.T, m *model, name string) config.Param {
	t.Helper()
	for range config.Params {
		if p := config.Params[m.cfgSettingsIdx]; p.Name == name {
			return p
		}
		m.updateCfgSettings(keyOf(tea.KeyDown))
	}
	t.Fatalf("parameter %s not reached", name)
	return config.Param{}
}

// TestCfgSettingsEditSaves: Enter opens the value prefilled, a valid
// value is stored and closes the field, an invalid one is refused and
// leaves it open.
func TestCfgSettingsEditSaves(t *testing.T) {
	cfg := config.Default()
	m := cfgSettingsModel(t, &cfg)
	selectParam(t, m, "message_ttl")

	m.updateCfgSettings(keyOf(tea.KeyEnter))
	if !m.cfgSettingsEditing || m.cfgSettingsBuf != "3m" {
		t.Fatalf("edit field: editing=%v buf=%q, want prefilled 3m", m.cfgSettingsEditing, m.cfgSettingsBuf)
	}
	for range len(m.cfgSettingsBuf) {
		m.updateCfgSettings(keyOf(tea.KeyBackspace))
	}
	m.updateCfgSettings(runes("0"))
	m.updateCfgSettings(keyOf(tea.KeyEnter))
	if !m.cfgSettingsEditing || cfg.MessageTTL != "3m" {
		t.Fatalf("invalid value: editing=%v stored=%q, want field open and value unchanged", m.cfgSettingsEditing, cfg.MessageTTL)
	}

	m.updateCfgSettings(keyOf(tea.KeyBackspace))
	m.updateCfgSettings(runes("4m"))
	m.updateCfgSettings(keyOf(tea.KeyEnter))
	if m.cfgSettingsEditing || cfg.MessageTTL != "4m" {
		t.Fatalf("valid value: editing=%v stored=%q, want field closed and 4m", m.cfgSettingsEditing, cfg.MessageTTL)
	}

	m.updateCfgSettings(keyOf(tea.KeyEnter))
	m.updateCfgSettings(runes("9"))
	m.updateCfgSettings(keyOf(tea.KeyEsc))
	if m.cfgSettingsEditing || !m.cfgSettingsMode || cfg.MessageTTL != "4m" {
		t.Fatal("Esc while editing must cancel the edit only")
	}
	m.updateCfgSettings(keyOf(tea.KeyEsc))
	if m.cfgSettingsMode {
		t.Fatal("Esc must close the popup")
	}
}

// TestCfgSettingsToggleAndDefault: Enter toggles a switch, d restores
// the selected parameter's default.
func TestCfgSettingsToggleAndDefault(t *testing.T) {
	cfg := config.Default()
	m := cfgSettingsModel(t, &cfg)
	selectParam(t, m, "strong_compression_enabled")
	m.updateCfgSettings(keyOf(tea.KeyEnter))
	if cfg.StrongCompressionEnabled || m.cfgSettingsEditing {
		t.Fatal("Enter must toggle the switch off without opening a field")
	}
	m.updateCfgSettings(runes("d"))
	if !cfg.StrongCompressionEnabled {
		t.Fatal("d must restore the default (on)")
	}
}

// TestCfgSettingsThresholdsLive: the lock and time nuke thresholds take
// effect at once, from the popup and from /cfg-reset.
func TestCfgSettingsThresholdsLive(t *testing.T) {
	cfg := config.Default()
	m := cfgSettingsModel(t, &cfg)
	selectParam(t, m, "interface_lock_timeout")
	m.updateCfgSettings(keyOf(tea.KeyEnter))
	m.cfgSettingsBuf = "45s"
	m.updateCfgSettings(keyOf(tea.KeyEnter))
	if m.interfaceLockTimeout != 45*time.Second {
		t.Fatalf("interfaceLockTimeout = %v, want 45s", m.interfaceLockTimeout)
	}
	m.cfgSettingsMode = false

	m.cmdCfgReset()
	if !m.cfgResetConfirmMode {
		t.Fatal("/cfg-reset must ask for confirmation")
	}
	m.cfgResetConfirmMode = false
	m.cfgResetConfirmed()
	if m.interfaceLockTimeout != 0 || cfg.InterfaceLockTimeout != "0s" {
		t.Fatalf("after reset: live %v, stored %q, want both at the default", m.interfaceLockTimeout, cfg.InterfaceLockTimeout)
	}
}

// TestCfgSettingsRenderFollowsSelection: on a small terminal the page
// scrolls so the selected parameter, down to the last one, stays shown.
func TestCfgSettingsRenderFollowsSelection(t *testing.T) {
	cfg := config.Default()
	m := cfgSettingsModel(t, &cfg)
	m.lastTermH = 20
	view := ansi.Strip(m.renderCfgSettings())
	first := config.Params[0].Name
	if !strings.Contains(view, "Advanced settings") || !strings.Contains(view, "▸ "+first+"  ") {
		t.Fatalf("first page:\n%s", view)
	}
	last := config.Params[len(config.Params)-1].Name
	selectParam(t, m, last)
	view = ansi.Strip(m.renderCfgSettings())
	if !strings.Contains(view, "▸ "+last) || strings.Contains(view, "  "+first+"  ") {
		t.Fatalf("last page:\n%s", view)
	}
	if h := strings.Count(view, "\n") + 1; h > m.lastTermH {
		t.Fatalf("popup is %d rows tall on a %d-row terminal", h, m.lastTermH)
	}
}

// TestCfgSettingsUnavailable: without the settings callbacks both
// commands report it instead of opening.
func TestCfgSettingsUnavailable(t *testing.T) {
	m := &model{}
	if m.cmdCfgSettings() == nil || m.cfgSettingsMode {
		t.Error("/cfg-settings opened without settings")
	}
	if m.cmdCfgReset() == nil || m.cfgResetConfirmMode {
		t.Error("/cfg-reset asked for confirmation without settings")
	}
}

// TestCfgSettingsHelpEveryParam: every parameter has its full
// explanation in every language, and ? shows it until any key.
func TestCfgSettingsHelpEveryParam(t *testing.T) {
	defer i18n.SetActive(i18n.LangEN)
	for _, l := range []string{"it", "en", "fr", "de", "es", "ro", "ru"} {
		i18n.SetActive(i18n.ParseLang(l))
		for _, p := range config.Params {
			if got := i18n.T(p.HelpKey()); got == p.HelpKey() || got == "" {
				t.Errorf("%s: no explanation for %s", l, p.Name)
			}
		}
	}
	i18n.SetActive(i18n.LangEN)
	cfg := config.Default()
	m := cfgSettingsModel(t, &cfg)
	p := selectParam(t, m, "cleanup_interval")
	m.updateCfgSettings(runes("?"))
	view := ansi.Strip(m.renderCfgSettings())
	if !m.cfgSettingsHelp || !strings.Contains(strings.Join(strings.Fields(view), " "), "How often the server drops") {
		t.Fatalf("? did not show the explanation of %s:\n%s", p.Name, view)
	}
	m.updateCfgSettings(runes("x"))
	if m.cfgSettingsHelp || !m.cfgSettingsMode {
		t.Fatal("any key must close the explanation and keep /cfg-settings open")
	}
}
