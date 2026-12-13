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
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/atotto/clipboard"
	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// netEntryDoneMsg ends an entry session: entering is true on the device
// that entered another network, false on the device that admitted it.
type netEntryDoneMsg struct {
	label    string
	err      error
	entering bool
}

// codePrompts are the prompts of a session that shows and asks codes
// through the code popups (indoorPromptMsg on prompts); after stop is
// closed they no longer wait for the user.
func codePrompts(prompts chan<- indoorPromptMsg, stop <-chan struct{}) devicenet.IndoorPrompts {
	return devicenet.IndoorPrompts{
		ShowCode: func(code string) {
			select {
			case prompts <- indoorPromptMsg{show: code}:
			case <-stop:
			}
		},
		AskCode: func(label string, wrong bool) (string, error) {
			a := &indoorAsk{label: label, wrong: wrong, reply: make(chan string, 1)}
			select {
			case prompts <- indoorPromptMsg{ask: a}:
			case <-stop:
				return "", errors.New("session ended")
			}
			select {
			case code := <-a.reply:
				if code != "" {
					return code, nil
				}
			case <-stop:
			}
			return "", errors.New("cancelled")
		},
	}
}

// cmdNetShowCard (/net-show-card) shows this device's network card as an
// animated QR and opens it to one device not in its network, until Esc
// or the end of a challenge's lifetime. A device with siblings is first
// asked to leave its network.
func (m *model) cmdNetShowCard() tea.Cmd {
	if m.networkCard == nil || m.openEntry == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_indoor_sync_unavailable")))
	}
	if m.indoorSyncing || m.netEntryBusy {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.indoor_sync_in_progress")))
	}
	card, err := m.networkCard()
	if errors.Is(err, keystore.ErrNetEntrySiblings) {
		return m.askLeaveForEntry()
	}
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err)))
	}
	uri := devicenet.NetworkCardURI(card)
	label := card.Entry.Label
	if label == "" {
		label = m.myDeviceLabel
	}
	cmd, err := m.startQRShow(fmt.Sprintf(i18n.T("devices.net_card_info"), label, "/net-add-device"), []byte(uri))
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err)))
	}
	m.qrShowNetCard = true
	m.qrShowDeadline = time.Now().Add(time.Duration(keymodel.ChallengeLifetime) * time.Second)
	prompts := make(chan indoorPromptMsg)
	stop := make(chan struct{})
	var once sync.Once
	stopOnce := func() { once.Do(func() { close(stop) }) }
	res := make(chan netEntryDoneMsg, 1)
	closeEntry := m.openEntry(codePrompts(prompts, stop), func(l string, err error) {
		stopOnce()
		res <- netEntryDoneMsg{label: l, err: err, entering: true}
	})
	m.netEntryBusy = true
	m.netCardURI, m.netCardLabel = uri, label
	m.netCardClose = func() {
		closeEntry()
		stopOnce()
	}
	m.indoorPrompts = prompts
	wait := func() tea.Msg { return <-res }
	return tea.Batch(cmd, waitIndoorPrompt(prompts), wait)
}

// netCardKey handles a key while the network card is on screen: c copies
// its URI, t saves it as a TXT file in the home directory, Esc closes
// it.
func (m *model) netCardKey(msg tea.KeyMsg) tea.Cmd {
	switch {
	case msg.Type == tea.KeyEsc || msg.Type == tea.KeyCtrlC:
		return m.closeNetCard()
	case msg.Type == tea.KeyRunes && len(msg.Runes) == 1 && (msg.Runes[0] == 'c' || msg.Runes[0] == 'C'):
		if err := clipboard.WriteAll(m.netCardURI); err != nil {
			m.appendToConsole(styleErr.Render(i18n.T("tui.info_copy_uri_failed")), true)
		} else {
			m.appendToConsole(styleOwnMsg.Render(i18n.T("tui.info_copy_uri_done")), false)
		}
	case msg.Type == tea.KeyRunes && len(msg.Runes) == 1 && (msg.Runes[0] == 't' || msg.Runes[0] == 'T'):
		dest, err := saveOneFile(startDirForIdentityQR(), "network-card-"+keystore.SanitizeBackupName(m.netCardLabel),
			SavedFile{Suffix: ".txt", Data: []byte(m.netCardURI + "\n")})
		if err != nil {
			m.appendToConsole(styleErr.Render(fmt.Sprintf(i18n.T("tui.err_save_error"), err.Error())), true)
		} else {
			m.appendToConsole(styleMeta.Render(fmt.Sprintf(i18n.T("tui.recv_file_saved"), dest)), false)
		}
	}
	return nil
}

// closeNetCard closes the network card shown on screen and ends the
// entry it opened.
func (m *model) closeNetCard() tea.Cmd {
	m.qrShowActive, m.qrShowNetCard, m.qrShowSender, m.qrShowFrame = false, false, nil, ""
	m.qrShowGen++
	if m.netCardClose != nil {
		m.netCardClose()
		m.netCardClose = nil
	}
	m.netEntryBusy = false
	m.appendToConsole(i18n.T("devices.net_card_closed"), false)
	return nil
}

// cmdNetAddDevice (/net-add-device) reads a network card: arg is its URI
// or a TXT file holding it; without arg the card is read as a QR, from an
// image or the camera (handleQRDecoded).
func (m *model) cmdNetAddDevice(arg string) tea.Cmd {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return m.cmdReadQR()
	}
	text := arg
	if !strings.HasPrefix(arg, devicenet.NetworkCardScheme) {
		path := arg
		if rest, ok := strings.CutPrefix(path, "~/"); ok {
			if home, err := os.UserHomeDir(); err == nil {
				path = home + "/" + rest
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err)))
		}
		text = string(raw)
	}
	return m.startNetAddDevice(text)
}

// startNetAddDevice parses the network card text, asks this device's
// network password and admits the card's device into this network,
// showing and asking the two codes.
func (m *model) startNetAddDevice(text string) tea.Cmd {
	if m.addDevice == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_indoor_sync_unavailable")))
	}
	card, err := devicenet.ParseNetworkCardURI(text)
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err)))
	}
	if m.indoorSyncing || m.netEntryBusy {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.indoor_sync_in_progress")))
	}
	return m.askNetPassword(func(m *model, password string) tea.Cmd {
		if m.indoorSyncing || m.netEntryBusy {
			return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.indoor_sync_in_progress")))
		}
		m.netEntryBusy = true
		m.appendToConsole(i18n.T("devices.net_add_device_started"), false)
		prompts := make(chan indoorPromptMsg)
		m.indoorPrompts = prompts
		addFn := m.addDevice
		run := func() tea.Msg {
			stop := make(chan struct{})
			defer close(stop)
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(keymodel.ChallengeLifetime)*time.Second+2*time.Minute)
			defer cancel()
			label, err := addFn(ctx, card, password, codePrompts(prompts, stop))
			return netEntryDoneMsg{label: label, err: err}
		}
		return tea.Batch(run, waitIndoorPrompt(prompts))
	})
}

// netEntryDone ends an entry session on screen and reports it.
func (m *model) netEntryDone(msg netEntryDoneMsg) tea.Cmd {
	m.netEntryBusy = false
	m.netCardClose = nil
	if m.qrShowNetCard {
		m.qrShowActive, m.qrShowNetCard, m.qrShowSender, m.qrShowFrame = false, false, nil, ""
		m.qrShowGen++
	}
	if m.confirmShow != nil && m.confirmShow.Indoor {
		m.confirmShow = nil
	}
	if m.indoorAsk != nil {
		m.indoorAsk, m.confirmCodeMode, m.confirmCodeBuf = nil, false, ""
	}
	line, failed := devicenet.NetEntryOutcomeLine(msg.label, msg.err, msg.entering, "/dev-confirm")
	if failed {
		return consoleErrTab(m.consoleIdx, styleErr.Render(line))
	}
	m.appendToConsole(line, false)
	return nil
}
