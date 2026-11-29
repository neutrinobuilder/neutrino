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
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// rootStep is where /sec-rotate-key stands.
type rootStep int

const (
	rootIdle rootStep = iota
	// rootWords: the 24 new words.
	rootWords
	// rootCheck: three of them asked again.
	rootCheck
	// rootState: the state of each other device of the identity.
	rootState
	// rootCode: the code shown on a device indicated as in use.
	rootCode
)

// rootCheckCount is how many of the new words are asked again.
const rootCheckCount = 3

// rootCodeRequestedMsg is the outcome of sending a device indicated as
// in use the challenge whose code it shows.
type rootCodeRequestedMsg struct{ err error }

// cmdRotateKey starts the substitution of the identity's key: the new
// words first, nothing is announced before they are written down.
func (m *model) cmdRotateKey(arg string) tea.Cmd {
	if strings.TrimSpace(arg) != "ROTATE" {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_root_rotate_confirm")))
	}
	if m.startRootSubstitution == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.add_contact_unavailable")))
	}
	seed, words, err := keystore.NewRootWords()
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
	}
	m.rootSeed, m.rootWordList, m.rootStep = seed, words, rootWords
	m.rootAsk = rand.Perm(len(words))[:rootCheckCount]
	m.rootAskIdx, m.rootBuf, m.rootInUse, m.rootDevIdx, m.rootChoice = 0, "", nil, 0, 0
	m.rootDevices = nil
	if m.ownDevices != nil {
		for _, d := range m.ownDevices() {
			if d.State != keymodel.Revoked {
				m.rootDevices = append(m.rootDevices, d)
			}
		}
	}
	return nil
}

// updateRootReplace handles the keys of /sec-rotate-key; handled is
// false when no step of it is open.
func (m *model) updateRootReplace(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.rootStep == rootIdle || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	if keyMsg.Type == tea.KeyEsc || keyMsg.Type == tea.KeyCtrlC {
		m.rootStep, m.rootSeed, m.rootWordList, m.rootBuf = rootIdle, nil, nil, ""
		return true, localTab(m.active, styleMeta.Render(i18n.T("tui.root_sub_cancelled")))
	}
	switch m.rootStep {
	case rootWords:
		if keyMsg.Type == tea.KeyEnter {
			m.rootStep = rootCheck
		}
	case rootCheck, rootCode:
		switch keyMsg.Type {
		case tea.KeyBackspace, tea.KeyDelete:
			if r := []rune(m.rootBuf); len(r) > 0 {
				m.rootBuf = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			if len(m.rootBuf) < 32 {
				m.rootBuf += string(keyMsg.Runes)
			}
		case tea.KeyEnter:
			typed := strings.TrimSpace(m.rootBuf)
			m.rootBuf = ""
			if m.rootStep == rootCheck {
				if !strings.EqualFold(typed, m.rootWordList[m.rootAsk[m.rootAskIdx]]) {
					return true, consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_root_sub_word_wrong")))
				}
				if m.rootAskIdx++; m.rootAskIdx == len(m.rootAsk) {
					return true, m.rootNextDevice()
				}
				return true, nil
			}
			dev := m.rootDevices[m.rootDevIdx]
			if err := m.checkRequesterCode(dev.Sibling, typed); err != nil {
				if errors.Is(err, keystore.ErrConfirmCode) {
					return true, consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_confirm_code_wrong")))
				}
				m.rootStep = rootState
				return true, consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
			}
			m.rootInUse = append(m.rootInUse, dev.ID)
			m.rootDevIdx++
			return true, m.rootNextDevice()
		}
	case rootState:
		switch keyMsg.Type {
		case tea.KeyUp:
			if m.rootChoice > 0 {
				m.rootChoice--
			}
		case tea.KeyDown:
			if m.rootChoice < 2 {
				m.rootChoice++
			}
		case tea.KeyEnter:
			dev := m.rootDevices[m.rootDevIdx]
			if m.rootChoice != 0 {
				m.rootDevIdx++
				return true, m.rootNextDevice()
			}
			if len(dev.Sibling) == 0 || m.requestRequesterCode == nil {
				return true, consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.err_root_sub_no_sibling"), ownDeviceName(dev))))
			}
			fn, id := m.requestRequesterCode, dev.Sibling
			return true, func() tea.Msg { return rootCodeRequestedMsg{err: fn(id)} }
		}
	}
	return true, nil
}

// rootNextDevice asks the state of the next device, or, when none is
// left, replaces the identity's key.
func (m *model) rootNextDevice() tea.Cmd {
	if m.rootDevIdx < len(m.rootDevices) {
		m.rootStep, m.rootChoice = rootState, 0
		return nil
	}
	seed, inUse, fn := m.rootSeed, m.rootInUse, m.startRootSubstitution
	m.rootStep, m.rootSeed, m.rootWordList = rootIdle, nil, nil
	consoleIdx := m.consoleIdx
	return func() tea.Msg {
		pub, mlkemPub, mldsaPub, err := fn(seed, inUse)
		if err != nil {
			return localDisplayMsg{tabIdx: consoleIdx, text: styleErr.Render(err.Error()), isError: true}
		}
		return rootRotationAdoptedMsg{newIdentityPub: pub, newMLKEMPub: mlkemPub, newMLDSAPub: mldsaPub, consoleKey: "tui.root_sub_started"}
	}
}

// renderRootReplace draws the open step of /sec-rotate-key; ok is false
// when none is open.
func (m model) renderRootReplace() (string, bool) {
	var sb strings.Builder
	switch m.rootStep {
	case rootWords:
		sb.WriteString(styleMeta.Render(i18n.T("tui.root_sub_words_title")) + "\n\n")
		for i, w := range m.rootWordList {
			sb.WriteString(fmt.Sprintf("%2d. %-12s", i+1, w))
			if i%4 == 3 {
				sb.WriteString("\n")
			}
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.root_sub_words_hint")))
	case rootCheck:
		sb.WriteString(fmt.Sprintf(i18n.T("tui.root_sub_check_prompt"), m.rootAsk[m.rootAskIdx]+1) + "\n\n" + m.rootBuf + "▌")
	case rootState:
		dev := m.rootDevices[m.rootDevIdx]
		sb.WriteString(styleMeta.Render(fmt.Sprintf(i18n.T("tui.root_sub_state_title"), ownDeviceName(dev))) + "\n\n")
		for i, k := range []string{"tui.root_sub_in_use", "tui.cosign_kind_dismissed", "tui.cosign_kind_seized"} {
			if i == m.rootChoice {
				sb.WriteString("  " + stylePaletteSel.Render(i18n.T(k)))
			} else {
				sb.WriteString("  " + stylePaletteDesc.Render(i18n.T(k)))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	case rootCode:
		dev := m.rootDevices[m.rootDevIdx]
		sb.WriteString(fmt.Sprintf(i18n.T("tui.root_sub_code_prompt"), ownDeviceName(dev)) + "\n\n" + m.rootBuf + "▌\n\n" + styleMeta.Render(i18n.T("tui.confirm_code_warning")))
	default:
		return "", false
	}
	return m.renderBoxPopup(sb.String()), true
}

// rootSubstitutionFn is how the TUI replaces the identity's key
// (TUIParams.StartRootSubstitution).
type rootSubstitutionFn func(seed []byte, inUse []keymodel.KeyID) (ed25519.PublicKey, []byte, []byte, error)

// rootChoiceTrigger opens, when contact pub has substitutions of its root
// waiting, the choice among their security codes; reports whether it
// opened.
func (m *model) rootChoiceTrigger(pub []byte, display string) bool {
	if m.contactSubstitutions == nil || len(m.myIdentityPub) != 32 {
		return false
	}
	subs := m.contactSubstitutions(pub)
	if len(subs) == 0 {
		return false
	}
	m.rootChoicePub, m.rootChoiceName, m.rootChoiceSubs, m.rootChoiceIdx = append([]byte(nil), pub...), display, subs, 0
	return true
}

// updateRootChoice handles the keys of the choice among a contact's new
// identity keys; handled is false when it is not open.
func (m *model) updateRootChoice(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.rootChoiceSubs == nil || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	switch keyMsg.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		m.rootChoiceSubs = nil
	case tea.KeyUp:
		if m.rootChoiceIdx > 0 {
			m.rootChoiceIdx--
		}
	case tea.KeyDown:
		if m.rootChoiceIdx < len(m.rootChoiceSubs) {
			m.rootChoiceIdx++
		}
	case tea.KeyEnter:
		subs, pub, idx := m.rootChoiceSubs, m.rootChoicePub, m.rootChoiceIdx
		m.rootChoiceSubs = nil
		var id *keymodel.KeyID
		if idx < len(subs) {
			k := subs[idx].ID()
			id = &k
		}
		change, err := m.chooseContactSubstitution(pub, id)
		if err != nil {
			return true, consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
		}
		if change == nil {
			m.appendToConsole(fmt.Sprintf(i18n.T("tui.root_choice_none"), m.rootChoiceName), false)
			return true, nil
		}
		return true, m.applyContactRoot(*change)
	}
	return true, nil
}

// renderRootChoice draws the choice among a contact's new identity keys.
func (m model) renderRootChoice() (string, bool) {
	if m.rootChoiceSubs == nil {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(i18n.T("tui.root_choice_title"), m.rootChoiceName, m.rootChoiceName) + "\n\n")
	for i, s := range m.rootChoiceSubs {
		code := shared.SafetyCode(m.myIdentityPub, ed25519.PublicKey(s.Identity.Identity))
		sb.WriteString(fmt.Sprintf(i18n.T("tui.root_choice_code"), i+1, code) + "\n")
	}
	sb.WriteString("\n")
	for i := 0; i <= len(m.rootChoiceSubs); i++ {
		label := i18n.T("tui.root_choice_none_option")
		if i < len(m.rootChoiceSubs) {
			label = fmt.Sprintf(i18n.T("tui.root_choice_option"), i+1)
		}
		if i == m.rootChoiceIdx {
			sb.WriteString("  " + stylePaletteSel.Render(label))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(label))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}
