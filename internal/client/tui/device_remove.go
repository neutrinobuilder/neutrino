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
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// removeStep is where /sec-device-remove stands.
type removeStep int

const (
	removeIdle removeStep = iota
	// removePick: the device to remove.
	removePick
	// removeKind: no longer in use or broken, or lost or seized.
	removeKind
	// removeNuke: for a lost or seized device of the sibling network,
	// the remote nuke offered first.
	removeNuke
	// removeSince: the time a lost or seized device left the user's
	// hands.
	removeSince
)

// sinceLayout is how the time of a seizure is typed.
const sinceLayout = "2006-01-02 15:04"

// removable returns the devices /sec-device-remove offers: every other
// device of the own graph not already revoked.
func (m model) removable() []keystore.OwnDevice {
	if m.ownDevices == nil {
		return nil
	}
	var out []keystore.OwnDevice
	for _, d := range m.ownDevices() {
		if d.State != keymodel.Revoked {
			out = append(out, d)
		}
	}
	return out
}

// ownDeviceName is how a device of the own graph is named: its label,
// or its fingerprint when this device knows no label for it.
func ownDeviceName(d keystore.OwnDevice) string {
	if d.Label != "" {
		return d.Label
	}
	return d.Fingerprint
}

// cmdDeviceRemoveTrigger opens the picker over the removable devices.
func (m *model) cmdDeviceRemoveTrigger() tea.Cmd {
	if m.requestRemoval == nil || len(m.removable()) == 0 {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_remove_none")))
	}
	m.removeIdx, m.removeStep, m.removeHeader = 0, removePick, ""
	return nil
}

// devicesSummary is what /sec-devices shows of the identity's devices:
// the case text, the devices with their state, the devices missing.
func (m model) devicesSummary() string {
	if m.ownSummary == nil {
		return ""
	}
	var others []keystore.OwnDevice
	if m.ownDevices != nil {
		others = m.ownDevices()
	}
	siblings := m.siblingDevicesNow()
	_, rotationPending := m.rootRotationPendingNow()
	note := func(d keystore.OwnDevice) string {
		if len(d.Sibling) == 0 {
			return ""
		}
		var notes []string
		if !deviceListed(siblings, d.Sibling) {
			notes = append(notes, i18n.T("tui.device_outside_network"))
		}
		if deviceIDListed(rotationPending, d.Sibling) {
			notes = append(notes, i18n.T("tui.device_rotation_pending"))
		}
		return strings.Join(notes, "  ")
	}
	return strings.Join(devicenet.SummaryLines(m.ownSummary(), others, note), "\n")
}

// updateDeviceRemove handles the keys of /sec-device-remove; handled is
// false when no step of it is open.
func (m *model) updateDeviceRemove(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.removeStep == removeIdle || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	if keyMsg.Type == tea.KeyEsc || keyMsg.Type == tea.KeyCtrlC {
		m.removeStep = removeIdle
		return true, localTab(m.active, styleMeta.Render(i18n.T("tui.remove_cancelled")))
	}
	switch m.removeStep {
	case removePick:
		list := m.removable()
		switch keyMsg.Type {
		case tea.KeyUp:
			if m.removeIdx > 0 {
				m.removeIdx--
			}
		case tea.KeyDown:
			if m.removeIdx < len(list)-1 {
				m.removeIdx++
			}
		case tea.KeyEnter:
			if m.removeIdx >= len(list) {
				m.removeStep = removeIdle
				return true, nil
			}
			m.removeTarget, m.removeIdx, m.removeStep = list[m.removeIdx], 0, removeKind
		}
	case removeKind:
		switch keyMsg.Type {
		case tea.KeyUp:
			if m.removeIdx > 0 {
				m.removeIdx--
			}
		case tea.KeyDown:
			if m.removeIdx < 2 {
				m.removeIdx++
			}
		case tea.KeyEnter:
			switch m.removeIdx {
			case 0:
				m.removeStep = removeIdle
				return true, nil
			case 1:
				m.removeStep = removeIdle
				return true, m.cmdRequestRemoval(keymodel.Dismissed, time.Time{})
			}
			m.startSeized(m.removeTarget)
		}
	case removeNuke:
		switch keyMsg.Type {
		case tea.KeyUp:
			m.removeIdx = 0
		case tea.KeyDown:
			m.removeIdx = 1
		case tea.KeyEnter:
			m.removeSinceBuf = m.proposedSince()
			if m.removeIdx != 0 {
				m.removeStep = removeSince
				return true, nil
			}
			// The nuke asks the network password, then the time of the
			// seizure follows.
			m.removeStep = removeIdle
			target := m.removeTarget
			return true, m.askNetPassword(func(m *model, password string) tea.Cmd {
				m.removeTarget, m.removeStep = target, removeSince
				if err := m.remoteNuke(target.Sibling, password); err != nil {
					return consoleErrTab(m.consoleIdx, styleErr.Render(netPwdError(err)))
				}
				m.appendToConsole(fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), ownDeviceName(target)), true)
				return nil
			})
		}
	case removeSince:
		switch keyMsg.Type {
		case tea.KeyBackspace, tea.KeyDelete:
			if r := []rune(m.removeSinceBuf); len(r) > 0 {
				m.removeSinceBuf = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			if len(m.removeSinceBuf) < len(sinceLayout) {
				m.removeSinceBuf += string(keyMsg.Runes)
			}
		case tea.KeyEnter:
			since, err := time.ParseInLocation(sinceLayout, strings.TrimSpace(m.removeSinceBuf), time.Local)
			if err != nil || since.After(time.Now()) {
				return true, consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_remove_since")))
			}
			m.removeStep = removeIdle
			return true, m.cmdRequestRemoval(keymodel.Seized, since)
		}
	}
	return true, nil
}

// cmdRequestRemoval asks to remove the chosen device and reports how far
// the removal is.
func (m *model) cmdRequestRemoval(kind keymodel.RemovalKind, since time.Time) tea.Cmd {
	target := m.removeTarget
	if err := m.requestRemoval(target.ID, kind, since); err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_remove", err)))
	}
	n, s := target.Removal+1, target.Threshold
	for _, d := range m.ownDevices() {
		if d.ID == target.ID {
			n, s = d.Removal, d.Threshold
		}
	}
	m.appendToConsole(fmt.Sprintf(i18n.T("tui.remove_progress"), ownDeviceName(target), n, s), false)
	if kind == keymodel.Seized {
		m.appendToConsole(fmt.Sprintf(i18n.T("tui.seized_done"), ownDeviceName(target)), false)
	}
	if n >= s {
		return nil
	}
	var outlook keystore.RemovalOutlook
	if m.removalOutlook != nil {
		outlook = m.removalOutlook(target.ID)
	}
	if outlook.Possible >= s {
		m.appendToConsole(i18n.T("tui.remove_need_more"), false)
		return nil
	}
	// Not enough devices to complete it: what follows, and the choice.
	name := ownDeviceName(target)
	if kind == keymodel.Dismissed {
		need := 2*s - 1
		missing := need - outlook.Possible
		if missing < 1 {
			missing = 1
		}
		date := "?"
		if !outlook.Expiry.IsZero() {
			date = outlook.Expiry.Local().Format(sinceLayout)
		}
		m.removeShortText = fmt.Sprintf(i18n.T("tui.remove_short_dismissed"), name, n, s, name, date, m.myUsername, need, missing)
	} else {
		m.removeShortText = fmt.Sprintf(i18n.T("tui.remove_short_seized"), name, n, s, name)
	}
	m.removeShort, m.removeShortIdx = kind, 0
	return nil
}

// updateRemoveShort handles the choice after a removal the devices at
// hand cannot complete; handled is false when it is not open.
func (m *model) updateRemoveShort(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.removeShort == 0 || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	switch keyMsg.Type {
	case tea.KeyUp:
		m.removeShortIdx = 0
	case tea.KeyDown:
		m.removeShortIdx = 1
	case tea.KeyEsc, tea.KeyCtrlC:
		m.removeShort = 0
	case tea.KeyEnter:
		kind, idx := m.removeShort, m.removeShortIdx
		m.removeShort = 0
		if idx != 0 {
			if kind == keymodel.Seized {
				m.appendToConsole(i18n.T("tui.remove_short_later"), false)
			}
			return true, nil
		}
		if kind == keymodel.Dismissed {
			m.appendToConsole(i18n.T("tui.remove_short_add_device"), false)
			return true, nil
		}
		return true, m.cmdRotateKey("ROTATE")
	}
	return true, nil
}

// renderRemoveShort draws the choice after a removal the devices at
// hand cannot complete.
func (m model) renderRemoveShort() (string, bool) {
	if m.removeShort == 0 {
		return "", false
	}
	options := []string{i18n.T("tui.remove_short_add_option"), i18n.T("tui.remove_short_ok_option")}
	if m.removeShort == keymodel.Seized {
		options = []string{i18n.T("android.rotate_key_button"), i18n.T("tui.remove_short_later_option")}
	}
	var sb strings.Builder
	sb.WriteString(m.removeShortText + "\n\n")
	for i, o := range options {
		if i == m.removeShortIdx {
			sb.WriteString("  " + stylePaletteSel.Render(o))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(o))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}

// renderDeviceRemove draws the open step of /sec-device-remove; ok is
// false when none is open.
func (m model) renderDeviceRemove() (string, bool) {
	var sb strings.Builder
	switch m.removeStep {
	case removePick:
		if m.removeHeader != "" {
			sb.WriteString(m.removeHeader + "\n\n" + styleMeta.Render(i18n.T("devices.pick_title")) + "\n\n")
		} else {
			sb.WriteString(styleMeta.Render(i18n.T("tui.remove_picker_title")) + "\n\n")
		}
		for i, d := range m.removable() {
			line := ownDeviceName(d)
			if d.Removal > 0 {
				line += "  " + fmt.Sprintf(i18n.T("tui.remove_requested"), d.Removal, d.Threshold)
			}
			if i == m.removeIdx {
				sb.WriteString("  " + stylePaletteSel.Render(line))
			} else {
				sb.WriteString("  " + stylePaletteDesc.Render(line))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	case removeKind:
		sb.WriteString(fmt.Sprintf(i18n.T("tui.remove_kind_title"), ownDeviceName(m.removeTarget)) + "\n\n")
		for i, k := range []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.remove_kind_dismissed"), i18n.T("tui.remove_kind_seized")} {
			if i == m.removeIdx {
				sb.WriteString("  " + stylePaletteSel.Render(k))
			} else {
				sb.WriteString("  " + stylePaletteDesc.Render(k))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remove_kind_hint")))
	case removeNuke:
		sb.WriteString(i18n.T("tui.remove_nuke_text") + "\n\n")
		for i, o := range []string{fmt.Sprintf(i18n.T("tui.remove_nuke_option"), ownDeviceName(m.removeTarget)), i18n.T("tui.remove_nuke_skip")} {
			if i == m.removeIdx {
				sb.WriteString("  " + stylePaletteSel.Render(o))
			} else {
				sb.WriteString("  " + stylePaletteDesc.Render(o))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	case removeSince:
		sb.WriteString(fmt.Sprintf(i18n.T("tui.remove_since_prompt"), ownDeviceName(m.removeTarget)) + "\n\n")
		sb.WriteString(m.removeSinceBuf + "▌\n\n")
		if since, err := time.ParseInLocation(sinceLayout, strings.TrimSpace(m.removeSinceBuf), time.Local); err == nil && m.removalPreview != nil {
			after := m.removalPreview(m.removeTarget.ID, since)
			if len(after) == 0 {
				sb.WriteString(styleMeta.Render(i18n.T("tui.remove_since_none")))
			} else {
				sb.WriteString(styleMeta.Render(i18n.T("tui.remove_since_list")) + "\n")
				for _, d := range after {
					line := ownDeviceName(d)
					if !d.Entered.IsZero() {
						line = fmt.Sprintf(i18n.T("tui.remove_since_entry"), line, d.Entered.Local().Format(sinceLayout))
					}
					sb.WriteString("  " + line + "\n")
				}
			}
			sb.WriteString("\n")
		}
		sb.WriteString(styleMeta.Render(i18n.T("tui.remove_since_hint")))
	default:
		return "", false
	}
	return m.renderBoxPopup(sb.String()), true
}

// reportValidDevices writes the case text in Console when the number of
// valid devices of the identity changed since the last check: a device
// entered or confirmed, removed or expired.
func (m *model) reportValidDevices() {
	if m.ownSummary == nil {
		return
	}
	sum := m.ownSummary()
	prev := m.lastValid
	m.lastValid = sum.Valid
	if prev == 0 || sum.Valid == prev {
		return
	}
	m.appendToConsole(fmt.Sprintf(i18n.T("devices.case_now"), sum.Valid), false)
	for _, l := range devicenet.CaseLines(sum.Valid, sum.Threshold) {
		m.appendToConsole(l, false)
	}
	if l := devicenet.MissingLine(sum.Valid, sum.Threshold); l != "" {
		m.appendToConsole(l, false)
	}
}

// thresholdAskTrigger opens the proposal of a lower threshold once it is
// due, unless it was put off in this session.
func (m *model) thresholdAskTrigger() {
	if m.thresholdAsk != 0 || m.thresholdAsked || m.thresholdProposal == nil || m.proposeThreshold == nil {
		return
	}
	if n, ok := m.thresholdProposal(); ok {
		m.thresholdAsk, m.thresholdAskIdx = n, 0
	}
}

// updateThresholdAsk handles the answer to the proposal of a lower
// threshold; handled is false when it is not open.
func (m *model) updateThresholdAsk(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.thresholdAsk == 0 || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	switch keyMsg.Type {
	case tea.KeyUp:
		m.thresholdAskIdx = 0
	case tea.KeyDown:
		m.thresholdAskIdx = 1
	case tea.KeyEsc, tea.KeyCtrlC:
		m.thresholdAsk, m.thresholdAsked = 0, true
	case tea.KeyEnter:
		n := m.thresholdAsk
		m.thresholdAsk = 0
		if m.thresholdAskIdx != 0 {
			m.thresholdAsked = true
			return true, nil
		}
		if err := m.proposeThreshold(n); err != nil {
			return true, consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
		}
		m.appendToConsole(fmt.Sprintf(i18n.T("tui.threshold_proposed"), n), false)
	}
	return true, nil
}

// renderThresholdAsk draws the proposal of a lower threshold.
func (m model) renderThresholdAsk() (string, bool) {
	if m.thresholdAsk == 0 {
		return "", false
	}
	var sum keystore.OwnSummary
	if m.ownSummary != nil {
		sum = m.ownSummary()
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(i18n.T("tui.threshold_propose"), sum.Valid, sum.Threshold, m.thresholdAsk, sum.Threshold) + "\n\n")
	for i, o := range []string{fmt.Sprintf(i18n.T("tui.threshold_propose_option"), m.thresholdAsk), i18n.T("tui.remove_short_later_option")} {
		if i == m.thresholdAskIdx {
			sb.WriteString("  " + stylePaletteSel.Render(o))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(o))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}

// choiceAsk is a question with options: the last option puts it off
// for this session.
type choiceAsk struct {
	key     string
	text    string
	options []string
	idx     int
	// pick runs the chosen option other than the last one, every option
	// when noLater.
	pick    func(m *model, idx int) tea.Cmd
	noLater bool
}

// SelfDestroyedAsk is a sibling that destroyed itself, with the notice
// shown on it.
type SelfDestroyedAsk struct {
	DeviceID []byte
	Text     string
}

// choiceTrigger opens the first question due and not put off: the
// removal of this device, a device to confirm again after a seizure, a
// device born from the backup of a device no longer among the user's, a
// device that refused its removal.
func (m *model) choiceTrigger() {
	if m.choice != nil {
		return
	}
	if len(m.choicePending) > 0 {
		m.choice, m.choicePending = m.choicePending[0], m.choicePending[1:]
		return
	}
	if m.selfRemoval != nil && m.answerSelfRemoval != nil {
		if ask, ok := m.selfRemoval(); ok && !m.choiceLater["self"] {
			m.choice = &choiceAsk{key: "self", text: devicenet.SelfRemovalLine(ask),
				options: []string{i18n.T("tui.self_removal_refuse"), i18n.T("tui.self_removal_ok"), i18n.T("tui.remove_short_later_option")},
				pick: func(m *model, idx int) tea.Cmd {
					if err := m.answerSelfRemoval(idx == 0); err != nil {
						return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
					}
					if idx == 0 {
						m.appendToConsole(i18n.T("tui.self_removal_refused"), false)
					}
					return nil
				}}
			return
		}
	}
	if m.selfDestroyedAsks != nil && m.selfDestroyedSeen != nil {
		for _, x := range m.selfDestroyedAsks() {
			x := x
			m.choice = &choiceAsk{key: "self_destroyed:" + hex.EncodeToString(x.DeviceID), text: x.Text, noLater: true,
				options: []string{i18n.T("tui.self_destroyed_ok"), i18n.T("tui.self_destroyed_passwords")},
				pick: func(m *model, idx int) tea.Cmd {
					if err := m.selfDestroyedSeen(x.DeviceID); err != nil {
						return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
					}
					if idx == 1 {
						m.passwdChoiceIdx, m.passwdChoiceMode = 0, true
					}
					return nil
				}}
			return
		}
	}
	if m.seizedAsks != nil {
		for _, a := range m.seizedAsks() {
			a := a
			key := "seized:" + a.Device.ID.String()
			if m.choiceLater[key] {
				continue
			}
			m.choice = &choiceAsk{key: key, text: fmt.Sprintf(i18n.T("tui.seized_other_text"), ownDeviceName(a.Device), a.Since.Local().Format(sinceLayout)),
				options: []string{i18n.T("tui.seized_other_confirm"), i18n.T("tui.remove_short_later_option")},
				pick: func(m *model, _ int) tea.Cmd {
					m.startSeizedFrom(a.Device, a.Since)
					return nil
				}}
			return
		}
	}
	if m.reconfirmAsks != nil {
		for _, ask := range m.reconfirmAsks() {
			ask := ask
			key := "reconfirm:" + ask.Device.ID.String()
			if m.choiceLater[key] {
				continue
			}
			m.choice = &choiceAsk{key: key, text: devicenet.ReconfirmLine(ask),
				options: []string{i18n.T("tui.reconfirm_mine"), i18n.T("tui.reconfirm_not_mine"), i18n.T("tui.remove_short_later_option")},
				pick: func(m *model, idx int) tea.Cmd {
					if idx == 1 {
						m.removeTarget = ask.Device
						return m.cmdRequestRemoval(keymodel.Seized, ask.Since)
					}
					var item devicenet.Cosign
					ok := false
					if m.reconfirmCosign != nil {
						item, ok = m.reconfirmCosign(ask)
					}
					if !ok || m.requestRequesterCode == nil {
						return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(ask.Device))))
					}
					fn := m.requestRequesterCode
					return func() tea.Msg { return cosignRequestedMsg{item: item, err: fn(item.Requester)} }
				}}
			return
		}
	}
	if m.returnedAsks != nil && m.returnedLine != nil && m.returnedDone != nil {
		for _, r := range m.returnedAsks() {
			r := r
			key := "returned:" + hex.EncodeToString(r.DeviceID)
			if m.choiceLater[key] {
				continue
			}
			m.choice = &choiceAsk{key: key, text: m.returnedLine(r),
				options: []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.remove_kind_dismissed"), i18n.T("tui.remove_kind_seized"), i18n.T("tui.remove_short_later_option")},
				pick:    func(m *model, idx int) tea.Cmd { return m.answerReturned(r, idx) }}
			return
		}
	}
	if m.joinAsks != nil && m.joinLine != nil && m.refuseJoin != nil {
		for _, a := range m.joinAsks() {
			a := a
			key := "join:" + hex.EncodeToString(a.DeviceID)
			text, ok := m.joinLine(a)
			if !ok || m.choiceLater[key] {
				continue
			}
			m.choice = &choiceAsk{key: key, text: text,
				options: []string{i18n.T("tui.reconfirm_mine"), i18n.T("tui.join_refuse"), i18n.T("tui.remove_short_later_option")},
				pick: func(m *model, idx int) tea.Cmd {
					target := SiblingInfo{DeviceID: a.DeviceID, Label: a.Label, ToConfirm: true}
					if idx == 0 {
						if m.requestConfirmation == nil {
							return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_confirm_none")))
						}
						return m.cmdRequestConfirmation(target)
					}
					if err := m.refuseJoin(a.DeviceID); err != nil {
						return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
					}
					m.appendToConsole(fmt.Sprintf(i18n.T("tui.join_refused"), siblingName(target)), false)
					return nil
				}}
			return
		}
	}
	if m.refusalAlerts == nil || m.answerRefusal == nil {
		return
	}
	for _, a := range m.refusalAlerts() {
		a := a
		key := "refusal:" + a.Device.ID.String()
		if m.choiceLater[key] {
			continue
		}
		name := ownDeviceName(a.Device)
		m.choice = &choiceAsk{key: key, text: devicenet.RefusalLine(a),
			options: []string{fmt.Sprintf(i18n.T("tui.refusal_with_me"), name), fmt.Sprintf(i18n.T("tui.refusal_not_with_me"), name), i18n.T("tui.remove_short_later_option")},
			pick: func(m *model, idx int) tea.Cmd {
				if idx == 0 {
					var item devicenet.Cosign
					ok := false
					if m.refusalCosign != nil {
						item, ok = m.refusalCosign(a)
					}
					if !ok || m.requestRequesterCode == nil {
						return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), name)))
					}
					fn := m.requestRequesterCode
					return func() tea.Msg { return cosignRequestedMsg{item: item, err: fn(item.Requester)} }
				}
				if err := m.answerRefusal(a, false); err != nil {
					return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
				}
				m.startSeized(a.Device)
				return nil
			}}
		return
	}
}

// answerReturned handles the answer about sibling r back after a
// silence: in use asks its code; no longer in use warns that it is on
// and offers lost or seized; lost or seized starts that procedure.
func (m *model) answerReturned(r keystore.Returned, idx int) tea.Cmd {
	name := siblingName(SiblingInfo{DeviceID: r.DeviceID})
	for _, s := range m.siblingDevicesNow() {
		if bytes.Equal(s.DeviceID, r.DeviceID) {
			name = siblingName(s)
		}
	}
	switch idx {
	case 0:
		var item devicenet.Cosign
		ok := false
		if m.returnedCosign != nil {
			item, ok = m.returnedCosign(r)
		}
		if !ok || m.requestRequesterCode == nil {
			return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), name)))
		}
		fn := m.requestRequesterCode
		return func() tea.Msg { return cosignRequestedMsg{item: item, err: fn(item.Requester)} }
	case 1:
		key := "returned_on:" + hex.EncodeToString(r.DeviceID)
		m.choice = &choiceAsk{key: key, text: fmt.Sprintf(i18n.T("tui.returned_on"), name, name),
			options: []string{i18n.T("tui.remove_kind_seized"), i18n.T("tui.remove_short_later_option")},
			pick:    func(m *model, _ int) tea.Cmd { return m.answerReturned(r, 2) }}
		return nil
	}
	if err := m.returnedDone(r.DeviceID); err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
	}
	if m.ownDevices != nil {
		for _, d := range m.ownDevices() {
			if bytes.Equal(d.Sibling, r.DeviceID) && d.State != keymodel.Revoked {
				m.startSeized(d)
				return nil
			}
		}
	}
	return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.returned_no_identity_device"), name)))
}

// startSeized opens the procedure for a lost or seized device at its
// first step: the remote nuke, or the time of the seizure.
func (m *model) startSeized(d keystore.OwnDevice) {
	m.startSeizedFrom(d, time.Time{})
}

// startSeizedFrom is startSeized proposing since as the time of the
// seizure, already given with another identity; zero proposes now.
func (m *model) startSeizedFrom(d keystore.OwnDevice, since time.Time) {
	m.removeTarget, m.removeIdx, m.removeHeader, m.removeSinceFrom = d, 0, "", since
	if len(d.Sibling) > 0 && m.remoteNuke != nil {
		m.removeStep = removeNuke
		return
	}
	m.removeSinceBuf, m.removeStep = m.proposedSince(), removeSince
}

// proposedSince is the time the procedure for a lost or seized device
// proposes, as typed.
func (m model) proposedSince() string {
	if m.removeSinceFrom.IsZero() {
		return time.Now().Format(sinceLayout)
	}
	return m.removeSinceFrom.Local().Format(sinceLayout)
}

// updateChoice handles the answer to the open question; handled is
// false when none is open.
func (m *model) updateChoice(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.choice == nil || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return true, nil
	}
	c := m.choice
	later := func() {
		if m.choiceLater == nil {
			m.choiceLater = map[string]bool{}
		}
		m.choiceLater[c.key] = true
		m.choice = nil
	}
	switch keyMsg.Type {
	case tea.KeyUp:
		if c.idx > 0 {
			c.idx--
		}
	case tea.KeyDown:
		if c.idx < len(c.options)-1 {
			c.idx++
		}
	case tea.KeyEsc, tea.KeyCtrlC:
		if c.noLater {
			return true, nil
		}
		later()
	case tea.KeyEnter:
		if c.idx == len(c.options)-1 && !c.noLater {
			later()
			return true, nil
		}
		m.choice = nil
		return true, c.pick(m, c.idx)
	}
	return true, nil
}

// renderChoice draws the open question.
func (m model) renderChoice() (string, bool) {
	if m.choice == nil {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString(m.choice.text + "\n\n")
	for i, o := range m.choice.options {
		if i == m.choice.idx {
			sb.WriteString("  " + stylePaletteSel.Render(o))
		} else {
			sb.WriteString("  " + stylePaletteDesc.Render(o))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n" + styleMeta.Render(i18n.T("tui.remote_nuke_picker_hint")))
	return m.renderBoxPopup(sb.String()), true
}
