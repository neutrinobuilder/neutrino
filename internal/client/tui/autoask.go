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
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
)

// autoAskBlock is how long the keyboard stays blocked once a question
// opened by itself, counted again from every key pressed meanwhile: keys
// already on their way (an Enter meant to send a message) never answer
// it, the answers show only after a pause.
const autoAskBlock = time.Second

// autoAskUnblockMsg redraws the screen once the block ends, so the
// answers appear.
type autoAskUnblockMsg struct{}

// autoAskID identifies the question or notice open by itself, "" if
// none: a new value blocks the keyboard for autoAskBlock.
func (m model) autoAskID() string {
	// The device popups the user opened come first, on screen and for
	// the keys (renderDevicePopup): a question below them is not shown.
	userOpen := m.removeStep != removeIdle || m.cosignStep != cosignIdle || m.rootStep != rootIdle || m.rootChoiceSubs != nil || m.devChoiceDevs != nil
	belowRestore := userOpen || m.restoreStep != restoreIdle || m.roomDangerText != "" || m.removeShort != 0
	switch {
	case m.choice != nil && !belowRestore && m.thresholdAsk == 0:
		return "choice:" + m.choice.key
	case m.fileOfferMode:
		return "offer:" + m.fileOfferTransferID
	case m.inviteModalMode && m.inviteModalKnock != nil:
		return "invite:" + m.inviteModalKnock.GroupID
	case m.groupNoJoinConfirmMode:
		return "nojoin:" + m.groupNoJoinConfirmGroupID
	case m.restoreStep != restoreIdle && !userOpen:
		return fmt.Sprintf("restore:%d:%d", m.restoreStep, m.restoreIdx)
	case m.thresholdAsk != 0 && !belowRestore:
		return fmt.Sprint("threshold:", m.thresholdAsk)
	case m.confirmShow != nil:
		return "code:" + m.confirmShow.Code
	case m.textPopupMode && m.textPopupAlert:
		return "alert"
	}
	return ""
}

// openAutoAsks opens the queued questions that wait for nothing else.
func (m *model) openAutoAsks() {
	if !m.textPopupMode {
		m.textPopupAlert = false
	}
	m.showAlertPopup()
	if !m.fileOfferMode {
		m.showNextFileOfferModal()
	}
	if !m.inviteModalMode {
		m.showNextInviteModal()
	}
	if !m.groupNoJoinConfirmMode {
		m.showNextGroupNoJoinModal()
	}
}

// inputBlocked reports whether the keyboard is still blocked after a
// question opened.
func (m model) inputBlocked() bool {
	return time.Now().Before(m.inputBlockedUntil)
}

// Update blocks the keyboard first, then lets a question opened by
// itself appear, then unblocks the keyboard after autoAskBlock: a key
// pressed meanwhile is dropped, never taken as an answer.
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if _, ok := msg.(autoAskUnblockMsg); ok {
		return m, nil
	}
	_, isKey := msg.(tea.KeyMsg)
	if isKey && m.inputBlocked() {
		// Still typing: the block restarts, so a key meant for something
		// else never reaches the answers.
		m.droppedKeys++
		return m, m.blockInput()
	}
	before := m.autoAskID()
	if isKey {
		m.openAutoAsks()
		if id := m.autoAskID(); id != "" && id != before {
			m.droppedKeys++
			return m, m.blockInput()
		}
	}
	nm, cmd := m.update(msg)
	mm, ok := nm.(model)
	if !ok {
		return nm, cmd
	}
	if !isKey {
		mm.openAutoAsks()
	}
	if id := mm.autoAskID(); id != "" && id != before {
		cmd = tea.Batch(cmd, mm.blockInput())
	}
	return mm, cmd
}

// blockInput blocks the keyboard for autoAskBlock and schedules the
// redraw that shows the answers.
func (m *model) blockInput() tea.Cmd {
	m.inputBlockedUntil = time.Now().Add(autoAskBlock)
	return tea.Tick(autoAskBlock, func(time.Time) tea.Msg { return autoAskUnblockMsg{} })
}

// answerKeys gives each option the letter that picks it: the first
// letter of its label, in the chosen language, not taken by an earlier
// option; a digit when no letter is left.
func answerKeys(options []string) []rune {
	taken := map[rune]bool{}
	keys := make([]rune, len(options))
	for i, o := range options {
		for _, r := range strings.ToLower(o) {
			if unicode.IsLetter(r) && !taken[r] {
				keys[i] = r
				break
			}
		}
		if keys[i] == 0 {
			for d := '1'; d <= '9'; d++ {
				if !taken[d] {
					keys[i] = d
					break
				}
			}
		}
		taken[keys[i]] = true
	}
	return keys
}

// answerPick returns the option the key picks, -1 for any other key:
// Enter never answers.
func answerPick(msg tea.KeyMsg, options []string) int {
	if msg.Type != tea.KeyRunes || len(msg.Runes) != 1 {
		return -1
	}
	r := unicode.ToLower(msg.Runes[0])
	for i, k := range answerKeys(options) {
		if k == r {
			return i
		}
	}
	return -1
}

// renderAnswers lists the options with their letter, or says the
// keyboard is blocked while it is.
func (m model) renderAnswers(options []string) string {
	if m.inputBlocked() {
		return styleMeta.Render(i18n.T("tui.ask_keyboard_blocked"))
	}
	keys := answerKeys(options)
	var sb strings.Builder
	for i, o := range options {
		sb.WriteString(fmt.Sprintf("  %s %s\n", stylePaletteSel.Render("("+string(keys[i])+")"), o))
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.ask_hint_letter")))
	return sb.String()
}

// acceptRejectOptions are the answers to an incoming file offer or a
// room invite.
func acceptRejectOptions() []string {
	return []string{i18n.T("tui.ask_accept"), i18n.T("tui.ask_reject")}
}

// noJoinOptions are the answers to the room nobody joined.
func noJoinOptions() []string {
	return []string{i18n.T("tui.group_no_join_close"), i18n.T("tui.group_no_join_wait")}
}

// closeHint is the hint of a notice opened by itself, followed while the
// keyboard is blocked by the notice of the block.
func (m model) closeHint(key string) string {
	if m.inputBlocked() {
		return i18n.T(key) + "\n" + i18n.T("tui.ask_keyboard_blocked")
	}
	return i18n.T(key)
}
