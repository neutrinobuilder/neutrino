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
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

// cfgSettingsLive are the parameters read again at each use on desktop,
// so a change applies at once; every other one at the next start.
var cfgSettingsLive = []string{
	"interface_lock_timeout", "time_nuke_timeout", "usb_nuke_enabled", "revoke_retry_limit",
	"sibling_heartbeat_interval", "sibling_detach_after", "sibling_update_expiry", "sibling_update_envelopes",
}

// cfgSettingsRow is one row of the /cfg-settings popup: a group title
// (param < 0) or a parameter (index into config.Params).
type cfgSettingsRow struct {
	group string
	param int
}

// cfgSettingsRows lists the popup's rows: each group's title followed by
// its parameters, in config.Params order.
func cfgSettingsRows() []cfgSettingsRow {
	var rows []cfgSettingsRow
	group := ""
	for i, p := range config.Params {
		if p.Group != group {
			group = p.Group
			rows = append(rows, cfgSettingsRow{group: group, param: -1})
		}
		rows = append(rows, cfgSettingsRow{group: group, param: i})
	}
	return rows
}

// cmdCfgSettings opens the /cfg-settings popup on its first parameter.
func (m *model) cmdCfgSettings() tea.Cmd {
	if m.settingsFn == nil || m.setSettingFn == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_cfg_settings_unavailable")))
	}
	m.cfgSettingsMode = true
	m.cfgSettingsIdx = 0
	m.cfgSettingsTop = 0
	m.cfgSettingsEditing = false
	m.cfgSettingsBuf = ""
	return nil
}

// cmdCfgReset asks for confirmation before resetting every setting.
func (m *model) cmdCfgReset() tea.Cmd {
	if m.resetSettingsFn == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_cfg_settings_unavailable")))
	}
	m.cfgResetConfirmMode = true
	return nil
}

// cfgResetConfirmed resets every setting, language included, and applies
// the defaults of the two thresholds that take effect immediately.
func (m *model) cfgResetConfirmed() tea.Cmd {
	if err := m.resetSettingsFn(); err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err.Error())))
	}
	d := config.Default()
	m.interfaceLockTimeout = d.InterfaceLockTimeoutDuration()
	m.timeNukeTimeout = d.TimeNukeTimeoutDuration()
	return localTab(m.consoleIdx, i18n.T("tui.cfg_reset_done"))
}

// cfgSettingsStore saves value for the parameter p; the lock and time
// nuke thresholds also take effect immediately. The result goes to the
// Console; ok is false when the value was refused.
func (m *model) cfgSettingsStore(p config.Param, value string) (tea.Cmd, bool) {
	if err := m.setSettingFn(p.Name, value); err != nil {
		return consoleErrTabNeutral(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.cfg_settings_invalid"), p.Name, err.Error()))), false
	}
	stored := m.settingsFn().ParamValue(p.Name)
	switch p.Name {
	case "interface_lock_timeout":
		if d, err := time.ParseDuration(stored); err == nil {
			m.interfaceLockTimeout = d
		}
	case "time_nuke_timeout":
		if d, err := time.ParseDuration(stored); err == nil {
			m.timeNukeTimeout = d
		}
	}
	return localTab(m.consoleIdx, fmt.Sprintf(i18n.T("tui.cfg_settings_saved"), p.Name, config.ParamDisplay(p, stored))), true
}

// updateCfgSettings handles a key while the /cfg-settings popup is open:
// Up/Down move between parameters (group titles are skipped), Enter
// edits the selected value (a switch is toggled), d restores its
// default, ? shows its full explanation (any key closes it), Esc closes.
// While editing, Enter saves and Esc cancels.
func (m *model) updateCfgSettings(msg tea.KeyMsg) tea.Cmd {
	p := config.Params[m.cfgSettingsIdx]
	if m.cfgSettingsHelp {
		m.cfgSettingsHelp = false
		return nil
	}
	if m.cfgSettingsEditing {
		switch msg.Type {
		case tea.KeyEsc, tea.KeyCtrlC:
			m.cfgSettingsEditing = false
			m.cfgSettingsBuf = ""
		case tea.KeyEnter:
			cmd, ok := m.cfgSettingsStore(p, m.cfgSettingsBuf)
			if ok {
				m.cfgSettingsEditing = false
				m.cfgSettingsBuf = ""
			}
			return cmd
		case tea.KeyBackspace:
			if r := []rune(m.cfgSettingsBuf); len(r) > 0 {
				m.cfgSettingsBuf = string(r[:len(r)-1])
			}
		case tea.KeySpace:
			m.cfgSettingsBuf += " "
		case tea.KeyRunes:
			m.cfgSettingsBuf += string(msg.Runes)
		}
		return nil
	}
	switch msg.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		m.cfgSettingsMode = false
	case tea.KeyUp:
		if m.cfgSettingsIdx > 0 {
			m.cfgSettingsIdx--
			m.cfgSettingsScroll()
		}
	case tea.KeyDown:
		if m.cfgSettingsIdx < len(config.Params)-1 {
			m.cfgSettingsIdx++
			m.cfgSettingsScroll()
		}
	case tea.KeyEnter:
		current := m.settingsFn().ParamValue(p.Name)
		if p.Kind == config.KindBool {
			next := "true"
			if current == "true" {
				next = "false"
			}
			cmd, _ := m.cfgSettingsStore(p, next)
			return cmd
		}
		m.cfgSettingsEditing = true
		m.cfgSettingsBuf = current
		m.cfgSettingsScroll()
	case tea.KeyRunes:
		if string(msg.Runes) == "?" {
			m.cfgSettingsHelp = true
			return nil
		}
		if string(msg.Runes) == "d" {
			cmd, _ := m.cfgSettingsStore(p, config.Default().ParamValue(p.Name))
			return cmd
		}
	}
	return nil
}

// cfgSettingsPage lays out the popup's rows: each row's rendered block,
// the row index of the selected parameter, the restart note and the
// rows available for blocks.
func (m model) cfgSettingsPage() (rows []cfgSettingsRow, blocks []string, sel int, note string, pageRows int) {
	_, innerW, pageRows := m.helpLayout()
	note = helpDescBlock(fmt.Sprintf(i18n.T("tui.cfg_settings_restart_note"), strings.Join(cfgSettingsLive, ", ")), innerW)
	pageRows -= lipgloss.Height(note)
	if pageRows < 3 {
		pageRows = 3
	}

	cfg := m.settingsFn()
	def := config.Default()
	rows = cfgSettingsRows()
	blocks = make([]string, len(rows))
	for i, r := range rows {
		if r.param < 0 {
			blocks[i] = styleMeta.Render(i18n.T(config.GroupKey(r.group)))
			continue
		}
		p := config.Params[r.param]
		value := config.ParamDisplay(p, cfg.ParamValue(p.Name))
		marker := "  "
		if r.param == m.cfgSettingsIdx {
			sel = i
			marker = "▸ "
			if m.cfgSettingsEditing {
				value = m.cfgSettingsBuf + "▌"
			}
		}
		line := marker + styleOwnMsg.Render(p.Name) + "  " + value + "  " +
			styleMeta.Render("("+fmt.Sprintf(i18n.T("tui.cfg_settings_default"), config.ParamDisplay(p, def.ParamValue(p.Name)))+")")
		blocks[i] = line + "\n" + helpDescBlock(i18n.T(p.DescKey()), innerW)
	}
	return rows, blocks, sel, note, pageRows
}

// cfgSettingsScroll moves the page start (cfgSettingsTop) just enough to
// show the selected parameter, with its group title when that is the
// row above it.
func (m *model) cfgSettingsScroll() {
	rows, blocks, sel, _, pageRows := m.cfgSettingsPage()
	top := m.cfgSettingsTop
	first := sel
	if first > 0 && rows[first-1].param < 0 {
		first--
	}
	if first < top {
		top = first
	}
	height := func(from, to int) int {
		h := 0
		for i := from; i <= to; i++ {
			h += lipgloss.Height(blocks[i])
		}
		return h
	}
	for top < sel && height(top, sel) > pageRows {
		top++
	}
	m.cfgSettingsTop = top
}

// renderCfgSettings draws the /cfg-settings popup, the same frame as
// /help: per parameter its name, current value and default, then its
// one-line description, from the page start cfgSettingsScroll keeps.
func (m model) renderCfgSettings() string {
	popupW, innerW, _ := m.helpLayout()
	if m.cfgSettingsHelp {
		p := config.Params[m.cfgSettingsIdx]
		def := config.ParamDisplay(p, config.Default().ParamValue(p.Name))
		content := styleOwnMsg.Render(p.Name) + "\n\n" +
			helpDescBlock(i18n.T(p.HelpKey()), innerW) + "\n\n" +
			styleMeta.Render(fmt.Sprintf(i18n.T("tui.cfg_settings_default"), def)) + "\n\n" +
			styleMeta.Render(i18n.T("tui.cfg_settings_help_close"))
		return lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("62")).
			Padding(0, 1).
			Width(popupW).
			Render(content)
	}
	_, blocks, _, note, pageRows := m.cfgSettingsPage()
	top := m.cfgSettingsTop
	if top >= len(blocks) {
		top = 0
	}

	var sb strings.Builder
	used := 0
	end := top
	for end < len(blocks) {
		h := lipgloss.Height(blocks[end])
		if used > 0 && used+h > pageRows {
			break
		}
		sb.WriteString(blocks[end] + "\n")
		used += h
		end++
	}

	hint := i18n.T("tui.cfg_settings_footer")
	if m.cfgSettingsEditing {
		hint = i18n.T("tui.cfg_settings_edit_footer")
	}
	nav := fmt.Sprintf("%d / %d", m.cfgSettingsIdx+1, len(config.Params))
	if top > 0 {
		nav = "↑ " + nav
	}
	if end < len(blocks) {
		nav += " ↓"
	}
	content := styleMeta.Render(i18n.T("tui.cfg_settings_title")) + "\n" +
		sb.String() +
		styleMeta.Render(note) + "\n" +
		styleMeta.Render("  "+nav+"   "+hint)

	return lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("62")).
		Padding(0, 1).
		Width(popupW).
		Render(content)
}
