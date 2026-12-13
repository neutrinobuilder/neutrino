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
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// cosignStep is where /dev-cosign stands.
type cosignStep int

const (
	cosignIdle cosignStep = iota
	// cosignPick: the request to confirm.
	cosignPick
	// cosignCode: the code shown on the device that asked.
	cosignCode
)

// cosignRequestedMsg is the outcome of sending the device that asked
// the challenge whose code it shows.
type cosignRequestedMsg struct {
	item devicenet.Cosign
	// after, when set, runs once the code matched and item is confirmed.
	after func(m *model) tea.Cmd
	err   error
}

// cmdDeviceCosignTrigger opens the picker over the requests of the other
// devices.
func (m *model) cmdDeviceCosignTrigger() tea.Cmd {
	if m.pendingCosigns == nil || len(m.pendingCosigns()) == 0 {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_cosign_none")))
	}
	m.cosignIdx, m.cosignStep = 0, cosignPick
	return nil
}

// updateDeviceCosign handles the keys of /dev-cosign; handled is
// false when no step of it is open.
func (m *model) updateDeviceCosign(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.cosignStep == cosignIdle || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	if keyMsg.Type == tea.KeyEsc || keyMsg.Type == tea.KeyCtrlC {
		m.cosignStep, m.cosignBuf = cosignIdle, ""
		return true, localTab(m.active, styleMeta.Render(i18n.T("tui.cosign_cancelled")))
	}
	switch m.cosignStep {
	case cosignPick:
		list := m.pendingCosigns()
		switch keyMsg.Type {
		case tea.KeyUp:
			if m.cosignIdx > 0 {
				m.cosignIdx--
			}
		case tea.KeyDown:
			if m.cosignIdx < len(list)-1 {
				m.cosignIdx++
			}
		case tea.KeyEnter:
			m.cosignStep = cosignIdle
			if m.cosignIdx >= len(list) {
				return true, nil
			}
			item, fn := list[m.cosignIdx], m.requestRequesterCode
			return true, func() tea.Msg { return cosignRequestedMsg{item: item, err: fn(item.Requester)} }
		}
	case cosignCode:
		switch keyMsg.Type {
		case tea.KeyBackspace, tea.KeyDelete:
			if r := []rune(m.cosignBuf); len(r) > 0 {
				m.cosignBuf = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			if len(m.cosignBuf) < 32 {
				m.cosignBuf += string(keyMsg.Runes)
			}
		case tea.KeyEnter:
			code, item := strings.TrimSpace(m.cosignBuf), m.cosignItem
			m.cosignStep, m.cosignBuf = cosignIdle, ""
			if code == "" {
				return true, localTab(m.active, styleMeta.Render(i18n.T("tui.cosign_cancelled")))
			}
			check := func(code string) error { return m.checkRequesterCode(item.Requester, code) }
			if item.Check != nil {
				check = item.Check
			}
			if err := check(code); err != nil {
				if errors.Is(err, keymodel.ErrChallengeExhausted) && item.Check != nil {
					return true, consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("devices.err_leave_code_exhausted"), item.RequesterName)))
				}
				if errors.Is(err, keystore.ErrConfirmCode) {
					m.cosignStep = cosignCode
					return true, consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_confirm_code_wrong")))
				}
				return true, consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
			}
			if !item.NetPassword {
				return true, m.cosignConfirm(item, "")
			}
			return true, m.askNetPassword(func(m *model, password string) tea.Cmd {
				return m.cosignConfirm(item, password)
			})
		}
	}
	return true, nil
}

// cosignConfirm confirms item, reports the outcome and runs what follows
// it (cosignAfter).
func (m *model) cosignConfirm(item devicenet.Cosign, password string) tea.Cmd {
	after := m.cosignAfter
	m.cosignAfter = nil
	line, err := item.Confirm(password)
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(netPwdError(err)))
	}
	if line != "" {
		m.appendToConsole(line, false)
	}
	if after != nil {
		return after(m)
	}
	return nil
}

// renderDeviceCosign draws the open step of /dev-cosign; ok is
// false when none is open.
func (m model) renderDeviceCosign() (string, bool) {
	var sb strings.Builder
	switch m.cosignStep {
	case cosignPick:
		sb.WriteString(styleMeta.Render(i18n.T("tui.cosign_picker_title")) + "\n\n")
		for i, c := range m.pendingCosigns() {
			if i == m.cosignIdx {
				sb.WriteString("  " + stylePaletteSel.Render(c.Text))
			} else {
				sb.WriteString("  " + stylePaletteDesc.Render(c.Text))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	case cosignCode:
		if m.cosignItem.Prompt != "" {
			sb.WriteString(m.cosignItem.Prompt + "\n\n")
		} else {
			n := m.cosignItem.RequesterName
			sb.WriteString(fmt.Sprintf(i18n.T("tui.cosign_code_prompt"), m.cosignItem.Text, n, n, n) + "\n\n")
		}
		sb.WriteString(m.cosignBuf + "▌\n\n" + styleMeta.Render(i18n.T("tui.confirm_code_warning")))
	default:
		return "", false
	}
	return m.renderBoxPopup(sb.String()), true
}
