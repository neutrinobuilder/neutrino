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

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// netLeaveDoneMsg ends the delivery of this device's leave notice: how
// many former siblings acknowledged it out of how many.
type netLeaveDoneMsg struct {
	acked, total int
}

// cmdNetLeave asks to confirm the exit of this device from its network,
// then the device network password (/net-leave).
func (m *model) cmdNetLeave() tea.Cmd {
	if m.leaveNetwork == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_indoor_sync_unavailable")))
	}
	m.choice = &choiceAsk{key: "net_leave", text: i18n.T("tui.net_leave_confirm"), noLater: true,
		options: []string{i18n.T("tui.net_leave_yes"), i18n.T("tui.net_leave_no")},
		pick: func(m *model, idx int) tea.Cmd {
			if idx != 0 {
				return nil
			}
			return m.askNetPassword(func(m *model, password string) tea.Cmd { return m.runNetLeave(password, nil) })
		}}
	return nil
}

// askLeaveForEntry asks a device with siblings, about to show its network
// card, to leave its network first; once out, the card opens.
func (m *model) askLeaveForEntry() tea.Cmd {
	if m.leaveNetwork == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_indoor_sync_unavailable")))
	}
	m.choice = &choiceAsk{key: "net_leave", text: i18n.T("devices.net_card_leave_first"), noLater: true,
		options: []string{i18n.T("tui.net_leave_yes"), i18n.T("tui.net_leave_no")},
		pick: func(m *model, idx int) tea.Cmd {
			if idx != 0 {
				return nil
			}
			return m.askNetPassword(func(m *model, password string) tea.Cmd {
				return m.runNetLeave(password, (*model).cmdNetShowCard)
			})
		}}
	return nil
}

// runNetLeave takes this device out of its network, runs then when not
// nil, and waits, in the background, for the delivery of the leave
// notice.
func (m *model) runNetLeave(password string, then func(*model) tea.Cmd) tea.Cmd {
	res := make(chan netLeaveDoneMsg, 1)
	err := m.leaveNetwork(password, func(acked, total int) { res <- netLeaveDoneMsg{acked: acked, total: total} })
	if errors.Is(err, keystore.ErrNetLeaveAlone) {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("keystore.err_net_leave_alone")))
	}
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(netPwdError(err)))
	}
	m.appendToConsole(i18n.T("devices.net_left"), false)
	if m.leaveCode != nil {
		if code := m.leaveCode(); code != "" {
			m.appendToConsole(devicenet.LeaveCodeLine(code, "/dev-list"), false)
		}
	}
	wait := func() tea.Msg { return <-res }
	if then != nil {
		return tea.Batch(then(m), wait)
	}
	return wait
}
