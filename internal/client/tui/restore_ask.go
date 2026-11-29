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
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// restoreStep is where the questions asked after a restore with no
// other device left stand.
type restoreStep int

const (
	restoreIdle restoreStep = iota
	// restoreDevice: the state of each other device of the identity.
	restoreDevice
	// restoreExtra: whether other devices are missing from the list.
	restoreExtra
)

// restoreAskTrigger opens the questions on the state of the identity's
// devices once they are due (Keystore.RestoreAskReady).
func (m *model) restoreAskTrigger() {
	if m.restoreStep != restoreIdle || m.restoreAskReady == nil || !m.restoreAskReady() {
		return
	}
	m.restoreDevs = nil
	if m.restoreAskDevices != nil {
		m.restoreDevs = m.restoreAskDevices()
	}
	m.restoreIdx, m.restoreChoice, m.restoreLost = 0, 0, false
	m.restoreStep = restoreDevice
	if len(m.restoreDevs) == 0 {
		m.restoreStep = restoreExtra
	}
}

// updateRestoreAsk handles the keys of the questions after a restore;
// handled is false when they are not open.
func (m *model) updateRestoreAsk(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.restoreStep == restoreIdle || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	options := 3
	if m.restoreStep == restoreExtra {
		options = 2
	}
	switch keyMsg.Type {
	case tea.KeyUp:
		if m.restoreChoice > 0 {
			m.restoreChoice--
		}
	case tea.KeyDown:
		if m.restoreChoice < options-1 {
			m.restoreChoice++
		}
	case tea.KeyEnter:
		choice := m.restoreChoice
		m.restoreChoice = 0
		if m.restoreStep == restoreExtra {
			if choice == 1 {
				m.restoreLost = true
			}
			return true, m.restoreAskFinish()
		}
		dev := m.restoreDevs[m.restoreIdx]
		switch choice {
		case 0:
			m.restoreStep = restoreIdle
			m.restoreAskDoneNow(false)
			return true, localTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.restore_ask_in_use"), ownDeviceName(dev), ownDeviceName(dev))))
		case 2:
			m.restoreLost = true
		}
		if m.restoreIdx++; m.restoreIdx == len(m.restoreDevs) {
			m.restoreStep = restoreExtra
		}
	}
	return true, nil
}

// restoreAskFinish closes the questions: with a device lost or seized
// the substitution of the identity's key starts, with no device in use;
// otherwise the key stays and the contacts confirm this device out of
// band.
func (m *model) restoreAskFinish() tea.Cmd {
	m.restoreStep = restoreIdle
	m.restoreAskDoneNow(!m.restoreLost)
	if !m.restoreLost {
		return localTab(m.consoleIdx, styleMeta.Render(fmt.Sprintf(i18n.T("tui.restore_ask_dismissed"), m.ownFingerprint)))
	}
	m.appendToConsole(i18n.T("tui.restore_ask_replace"), false)
	cmd := m.cmdRotateKey("ROTATE")
	m.rootDevices = nil
	return cmd
}

func (m *model) restoreAskDoneNow(keepRoot bool) {
	if m.restoreAskDone != nil {
		m.restoreAskDone(keepRoot)
	}
}

// renderRestoreAsk draws the questions after a restore.
func (m model) renderRestoreAsk() (string, bool) {
	if m.restoreStep == restoreIdle {
		return "", false
	}
	var sb strings.Builder
	var options []string
	if m.restoreStep == restoreDevice {
		if m.restoreIdx == 0 {
			sb.WriteString(i18n.T("tui.restore_ask_intro") + "\n\n")
		}
		sb.WriteString(fmt.Sprintf(i18n.T("tui.root_sub_state_title"), ownDeviceName(m.restoreDevs[m.restoreIdx])) + "\n\n")
		options = []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.cosign_kind_dismissed"), i18n.T("tui.cosign_kind_seized")}
	} else {
		sb.WriteString(i18n.T("tui.restore_ask_extra") + "\n\n")
		options = []string{i18n.T("tui.restore_ask_extra_no"), i18n.T("tui.restore_ask_extra_yes")}
	}
	for i, o := range options {
		if i == m.restoreChoice {
			sb.WriteString("  " + stylePaletteSel.Render(o))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(o))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}

// devChoiceTrigger opens, when contact pub has devices to confirm, the
// comparison of their fingerprints (/sec-verify). Reports whether it
// opened.
func (m *model) devChoiceTrigger(pub []byte, display string) bool {
	if m.contactDevicesToConfirm == nil {
		return false
	}
	devs := m.contactDevicesToConfirm(pub)
	if len(devs) == 0 {
		return false
	}
	m.devChoicePub, m.devChoiceName, m.devChoiceDevs, m.devChoiceIdx = append([]byte(nil), pub...), display, devs, 0
	return true
}

// updateDevChoice handles the keys of the comparison of a contact's
// devices to confirm; handled is false when it is not open.
func (m *model) updateDevChoice(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.devChoiceDevs == nil || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	switch keyMsg.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		m.devChoiceDevs = nil
	case tea.KeyUp:
		if m.devChoiceIdx > 0 {
			m.devChoiceIdx--
		}
	case tea.KeyDown:
		if m.devChoiceIdx < len(m.devChoiceDevs) {
			m.devChoiceIdx++
		}
	case tea.KeyEnter:
		devs, idx := m.devChoiceDevs, m.devChoiceIdx
		m.devChoiceDevs = nil
		if idx == len(devs) {
			return true, localTab(m.consoleIdx, styleMeta.Render(fmt.Sprintf(i18n.T("tui.dev_choice_none"), m.devChoiceName)))
		}
		if err := m.confirmContactDevice(m.devChoicePub, devs[idx].ID); err != nil {
			return true, consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
		}
		return true, localTab(m.consoleIdx, styleMeta.Render(fmt.Sprintf(i18n.T("tui.dev_choice_done"), m.devChoiceName)))
	}
	return true, nil
}

// renderDevChoice draws the comparison of a contact's devices to
// confirm.
func (m model) renderDevChoice() (string, bool) {
	if m.devChoiceDevs == nil {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(i18n.T("tui.dev_choice_title"), m.devChoiceName, m.devChoiceName) + "\n\n")
	for i, d := range m.devChoiceDevs {
		sb.WriteString(fmt.Sprintf(i18n.T("tui.dev_choice_fingerprint"), i+1, d.Fingerprint) + "\n")
	}
	sb.WriteString("\n")
	for i := 0; i <= len(m.devChoiceDevs); i++ {
		label := i18n.T("tui.dev_choice_none_option")
		if i < len(m.devChoiceDevs) {
			label = fmt.Sprintf(i18n.T("tui.dev_choice_option"), i+1)
		}
		if i == m.devChoiceIdx {
			sb.WriteString("  " + stylePaletteSel.Render(label))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(label))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}

// roomDangerNames are the names of the members of tab in danger: someone
// else may speak as them.
func (m model) roomDangerNames(tab *roomTab) []string {
	if tab == nil {
		return nil
	}
	var names []string
	for _, gm := range tab.groupMembers {
		if len(gm.IdentityPub) != 32 || bytes.Equal(gm.IdentityPub, m.myIdentityPub) {
			continue
		}
		if (tab.cli != nil && m.memberEndangered(tab, gm.IdentityPub)) || tab.dangerReported[client.MemberKeyOf(gm.IdentityPub)] {
			names = append(names, gm.Username)
		}
	}
	return names
}

// sendDangerNotices reports the members in danger of every open room
// to the other members (roomDangerCmds).
func (m *model) sendDangerNotices() tea.Cmd {
	var cmds []tea.Cmd
	for _, tab := range m.tabs {
		cmds = append(cmds, m.roomDangerCmds(tab)...)
	}
	return tea.Batch(cmds...)
}

// memberEndangered reports whether member pub of tab is in danger for
// this device: a contact in danger, or a contact whose device in this
// room (the host's, for the host) is no longer valid.
func (m *model) memberEndangered(tab *roomTab, pub []byte) bool {
	if m.contactInDanger != nil && m.contactInDanger(pub) {
		return true
	}
	if m.resolveContactByPub(pub) == nil {
		return false
	}
	key := client.MemberKeyOf(pub)
	if key == tab.hostKey && tab.hostKey != m.myKey() {
		return !tab.cli.HostStillValid()
	}
	dev, ok := tab.cli.LastMemberDevice(key)
	return ok && m.validDeviceOf != nil && !m.validDeviceOf(pub, dev)
}

// roomDangerCmds reports the members of tab in danger
// (memberEndangered) to the other members, once per member while the
// room's composition stays the same: a member_danger knock to each other
// member's device, directly, never through the room's host, which may
// be the device in danger and drop it. The knocks are sealed here, so
// the room may close right after.
func (m *model) roomDangerCmds(tab *roomTab) []tea.Cmd {
	if tab == nil || tab.cli == nil || tab.groupID == "" || m.sealMemberDanger == nil {
		return nil
	}
	dial := m.dialTor
	timeout := m.knockHttpTimeout
	var cmds []tea.Cmd
	for _, gm := range tab.groupMembers {
		if len(gm.IdentityPub) != 32 || bytes.Equal(gm.IdentityPub, m.myIdentityPub) || !m.memberEndangered(tab, gm.IdentityPub) {
			continue
		}
		key := client.MemberKeyOf(gm.IdentityPub)
		if tab.dangerSent[key] {
			continue
		}
		if tab.dangerSent == nil {
			tab.dangerSent = map[shared.HexKey]bool{}
		}
		tab.dangerSent[key] = true
		notice := shared.DangerNotice{IdentityPub: append([]byte(nil), gm.IdentityPub...), Host: key == tab.hostKey}
		for _, to := range tab.groupMembers {
			toKey := client.MemberKeyOf(to.IdentityPub)
			if toKey == key || bytes.Equal(to.IdentityPub, m.myIdentityPub) {
				continue
			}
			dev, ok := m.memberDevice(tab, toKey)
			if !ok {
				continue
			}
			addr, body, err := m.sealMemberDanger(tab.groupID, to.IdentityPub, dev, notice)
			if err != nil {
				client.Dbg("member_danger: seal for %s: %v", keyFingerprint(toKey), err)
				continue
			}
			cmds = append(cmds, func() tea.Msg {
				postKnockBody(dial, addr, body, timeout)
				return nil
			})
		}
	}
	return cmds
}

// postKnockBody posts an already sealed knock body to the device at
// addr, once, ignoring the answer (always the same 202).
func postKnockBody(dial func(context.Context, string, string) (net.Conn, error), addr, body string, timeout time.Duration) {
	httpCli := &http.Client{
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:   timeout,
	}
	resp, err := httpCli.Post("http://"+addr+"/knock", "text/plain", strings.NewReader(body))
	if err == nil {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck
		resp.Body.Close()
	}
}

// applyMemberDanger handles a member_danger knock: the sender reports
// a member of room k.GroupID in danger. Only a member of that open room
// is heard about one of its other members.
func (m *model) applyMemberDanger(k shared.KnockPayload) {
	if k.Danger == nil || k.GroupID == "" {
		return
	}
	for _, tab := range m.tabs {
		if tab == nil || tab.groupID != k.GroupID {
			continue
		}
		from := client.MemberKeyOf(k.FromIdentityPub)
		isMember := func(key shared.HexKey) bool {
			return slices.ContainsFunc(tab.groupMembers, func(gm GroupMember) bool { return client.MemberKeyOf(gm.IdentityPub) == key })
		}
		if !isMember(from) || !isMember(client.MemberKeyOf(k.Danger.IdentityPub)) {
			return
		}
		m.applyDangerNotice(tab, *k.Danger)
		return
	}
}

// applyDangerNotice handles a member reported in danger by another
// member of tab: for a member that is neither this identity nor one of
// its contacts, the member is shown in danger and the question opens.
func (m *model) applyDangerNotice(tab *roomTab, n shared.DangerNotice) {
	if len(n.IdentityPub) != 32 {
		return
	}
	if bytes.Equal(n.IdentityPub, m.myIdentityPub) || m.resolveContactByPub(n.IdentityPub) != nil {
		return
	}
	key := client.MemberKeyOf(n.IdentityPub)
	if tab.dangerReported[key] {
		return
	}
	if tab.dangerReported == nil {
		tab.dangerReported = map[shared.HexKey]bool{}
	}
	tab.dangerReported[key] = true
	name := m.memberName(tab, key)
	text := fmt.Sprintf(i18n.T("tui.member_danger_notice"), name, name, name)
	options := []string{i18n.T("tui.self_destroyed_ok"), i18n.T("tui.member_danger_leave")}
	leave := 1
	if n.Host {
		text = fmt.Sprintf(i18n.T("tui.member_danger_host"), name)
		options = []string{i18n.T("tui.member_danger_leave"), i18n.T("tui.member_danger_stay")}
		leave = 0
	}
	m.choicePending = append(m.choicePending, &choiceAsk{key: "member_danger:" + string(key), text: text, options: options, noLater: true,
		pick: func(m *model, idx int) tea.Cmd {
			if idx != leave {
				return nil
			}
			for i, t := range m.tabs {
				if t == tab {
					m.active = i
					return m.cmdExit()
				}
			}
			return nil
		}})
	m.choiceTrigger()
}

// roomDangerNotice is the notice fixed under the members of tab while
// one of them is in danger, empty when none is.
func (m model) roomDangerNotice(tab *roomTab) string {
	names := m.roomDangerNames(tab)
	if len(names) == 0 {
		return ""
	}
	text := fmt.Sprintf(i18n.T("tui.room_danger_notice"), strings.Join(names, ", "))
	if w := m.vp.Width; w > 0 {
		text = ansi.Wrap(text, w, " ")
	}
	return styleErr.Render(text)
}

// updateRoomDanger handles the answer to the warning before the first
// message to a room with members in danger: Enter writes anyway, Esc
// keeps the message unsent.
func (m *model) updateRoomDanger(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.roomDangerText == "" || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	switch keyMsg.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		m.roomDangerText, m.roomDangerTab = "", nil
		return true, localTab(m.active, styleMeta.Render(i18n.T("tui.room_danger_cancelled")))
	case tea.KeyEnter:
		text, tab := m.roomDangerText, m.roomDangerTab
		m.roomDangerText, m.roomDangerTab = "", nil
		tab.dangerAck = true
		if m.tabs[m.active] != tab {
			return true, nil
		}
		return true, m.sendMessage(text)
	}
	return true, nil
}

// renderRoomDanger draws the warning before the first message to a room
// with members in danger.
func (m model) renderRoomDanger() (string, bool) {
	if m.roomDangerText == "" {
		return "", false
	}
	names := strings.Join(m.roomDangerNames(m.roomDangerTab), ", ")
	body := fmt.Sprintf(i18n.T("tui.room_danger_confirm"), names, names) + "\n\n" + styleMeta.Render(i18n.T("tui.room_danger_hint"))
	return m.renderBoxPopup(body), true
}
