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
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
)

// NetAttach is everything the interface uses from a running network:
// the transport, the identity's hidden service and the local room
// server. It reaches the interface when the connection is up.
type NetAttach struct {
	NetworkName    string
	DialTor        func(context.Context, string, string) (net.Conn, error)
	IsolatedDialer func(ctx context.Context, token string) func(context.Context, string, string) (net.Conn, error)
	CheckCircuits  func() bool
	CheckHS        func() bool
	RestartNetwork func() error
	KnockCh        <-chan shared.KnockPayload
	TorLogCh       <-chan string
	MyAddr         string
	LocalHost      string
	LocalPort      int
	AddRoom        func(roomID string, label string, identityPub ed25519.PublicKey)
	BanMember      func(roomID string, identityPub []byte, userID string) bool
	ServerQueued   func() int
	HSPublished    bool
}

// NetEvent is one event of the connection, sent by the caller on
// TUIParams.NetEvents: a progress line for the Console, the network
// attached, the network detached, or a failed connection.
type NetEvent struct {
	Line string
	// LineKind and LineAddr classify Line for a swap to the decoy, as
	// TUIParams.BootLog does.
	LineKind client.ConsoleKind
	LineAddr string
	Attach   *NetAttach
	Detached bool
	Err      error
}

// netEventMsg carries one NetEvent into Update.
type netEventMsg struct{ ev NetEvent }

// connStep is where the connection popup stands.
type connStep int

const (
	connIdle connStep = iota
	// connMenu: the choices before connecting.
	connMenu
	// connAddSource: bridges from a QR, file or camera.
	connAddSource
	// connRemoveConfirm: removal of the saved bridges, to confirm.
	connRemoveConfirm
)

// offline reports whether the interface runs before the connection and
// is not connected now: network commands are refused.
func (m model) offline() bool {
	return m.netEvents != nil && !m.connected
}

// waitForNetEvent waits for the next connection event.
func (m model) waitForNetEvent() tea.Cmd {
	ch := m.netEvents
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return netEventMsg{ev: ev}
	}
}

// handleNetEvent applies one connection event.
func (m *model) handleNetEvent(ev NetEvent) tea.Cmd {
	cmds := []tea.Cmd{m.waitForNetEvent()}
	if ev.Line != "" && m.consoleIdx >= 0 && m.consoleIdx < len(m.tabs) {
		m.addLines(m.tabs[m.consoleIdx], chatLine{isSystem: true, plain: true, text: styleMeta.Render(ev.Line),
			consoleKind: ev.LineKind, consoleAddr: ev.LineAddr})
	}
	switch {
	case ev.Err != nil:
		m.connecting = false
		m.appendToConsole(styleErr.Render(ev.Err.Error()), true)
	case ev.Attach != nil:
		cmds = append(cmds, m.attachNet(ev.Attach))
	case ev.Detached:
		m.detachNet()
		m.appendToConsole(styleMeta.Render(i18n.T("tui.net_disconnected")), false)
	}
	m.refreshViewport()
	return tea.Batch(cmds...)
}

// attachNet takes the network into the interface and starts what runs
// only while connected: knocks, the network log and the probes.
func (m *model) attachNet(n *NetAttach) tea.Cmd {
	m.connected, m.connecting = true, false
	m.netGen++
	m.dialTor = n.DialTor
	m.isolatedDialer = n.IsolatedDialer
	m.checkCircuits = n.CheckCircuits
	m.checkHS = n.CheckHS
	m.restartNetwork = n.RestartNetwork
	m.knockCh = n.KnockCh
	m.torLogCh = n.TorLogCh
	m.myAddr = n.MyAddr
	m.localHost = n.LocalHost
	m.localPort = n.LocalPort
	m.addRoom = n.AddRoom
	m.banMember = n.BanMember
	m.serverQueued = n.ServerQueued
	m.hsUp, m.torUp, m.torIn = nil, nil, nil
	if n.HSPublished && n.MyAddr != "" {
		t := true
		m.hsUp = &t
	}
	if m.torTabIdx >= 0 && m.torTabIdx < len(m.tabs) && n.NetworkName != "" {
		m.tabs[m.torTabIdx].name = n.NetworkName
	}
	return tea.Batch(m.netCmds()...)
}

// netCmds starts the waits and the probes of a connected network, each
// probe tagged with the current connection.
func (m model) netCmds() []tea.Cmd {
	gen := m.netGen
	var cmds []tea.Cmd
	if m.knockCh != nil {
		cmds = append(cmds, m.waitForKnock())
	}
	if m.torLogCh != nil {
		cmds = append(cmds, m.waitForTorLog())
	}
	if m.checkCircuits != nil || m.dialTor != nil {
		cmds = append(cmds, tea.Tick(m.torProbeInitialDelay, func(time.Time) tea.Msg { return tickTorProbeMsg{gen: gen} }))
	}
	if m.dialTor != nil {
		cmds = append(cmds, tea.Tick(m.selfProbeInterval, func(time.Time) tea.Msg { return tickSelfProbeMsg{gen: gen} }))
		cmds = append(cmds, tea.Tick(m.warmupInitialDelay, func(time.Time) tea.Msg { return warmupMsg{gen: gen} }))
		cmds = append(cmds, tea.Tick(m.activeInitialDelay, func(time.Time) tea.Msg { return tickActiveMsg{gen: gen} }))
	}
	return cmds
}

// detachNet closes every open room, as /grp-exit does, and drops the
// network from the interface: the network commands are refused again.
func (m *model) detachNet() {
	for i := len(m.tabs) - 1; i >= 0; i-- {
		if m.tabs[i].groupID != "" {
			m.closeTabAt(i)
		}
	}
	m.connected, m.connecting = false, false
	m.netGen++
	m.dialTor, m.isolatedDialer = nil, nil
	m.checkCircuits, m.checkHS, m.restartNetwork = nil, nil, nil
	m.knockCh, m.torLogCh = nil, nil
	m.myAddr, m.localHost, m.localPort = "", "", 0
	m.addRoom, m.banMember, m.serverQueued = nil, nil, nil
	m.hsUp, m.torUp, m.torIn = nil, nil, nil
	m.probing = false
	if m.active >= len(m.tabs) {
		m.active = m.consoleIdx
	}
}

// errNotConnected is the answer of a network command before the
// connection.
func (m *model) errNotConnected() tea.Cmd {
	return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_not_connected")))
}

// cmdNetConnect opens the connection popup, while not connected.
func (m *model) cmdNetConnect() tea.Cmd {
	if m.netEvents == nil || m.connected {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_already_connected")))
	}
	if m.connecting {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_connecting")))
	}
	m.connStep = connMenu
	m.qrForBridges = false
	return nil
}

// cmdNetDisconnect stops the network and goes back to the state before
// the connection, without leaving.
func (m *model) cmdNetDisconnect() tea.Cmd {
	if m.netEvents == nil || !m.connected || m.disconnectFn == nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("tui.err_not_connected_plain")))
	}
	m.detachNet()
	m.appendToConsole(styleMeta.Render(i18n.T("tui.net_disconnected")), false)
	fn := m.disconnectFn
	return func() tea.Msg {
		fn()
		return nil
	}
}

// netConfig is the current network choice of the settings.
func (m model) netConfig() config.Config {
	if m.settingsFn == nil {
		return config.Config{}
	}
	return m.settingsFn()
}

// bridgesSaved counts the saved bridge lines.
func (m model) bridgesSaved() int {
	if m.bridgesPath == "" {
		return 0
	}
	return tornode.CountBridgeLines(m.bridgesPath)
}

// updateNet saves a change of the network choice.
func (m *model) updateNet(change func(*config.Config) error) tea.Cmd {
	if m.updateNetConfig == nil {
		return nil
	}
	if err := m.updateNetConfig(change); err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
	}
	return nil
}

// bridgesDoneMsg carries the outcome of a bridge download.
type bridgesDoneMsg struct {
	lines []string
	err   error
}

// downloadBridgesCmd fetches the bridges of every supported type and
// saves them, replacing the saved ones.
func (m model) downloadBridgesCmd() tea.Cmd {
	path := m.bridgesPath
	return func() tea.Msg {
		cli := &http.Client{Timeout: 30 * time.Second}
		var lines []string
		var all []string
		for _, tr := range tornode.BridgeTransports {
			bridges, err := tornode.FetchBridges(context.Background(), cli, tr)
			if err != nil {
				lines = append(lines, strings.TrimSpace(i18n.T("bridges.warn_transport", tr, err)))
				continue
			}
			lines = append(lines, strings.TrimSpace(i18n.T("bridges.downloading", tr))+" "+strings.TrimSpace(i18n.T("bridges.found_count", len(bridges))))
			all = append(all, bridges...)
		}
		if len(all) == 0 {
			return bridgesDoneMsg{lines: lines, err: errors.New(i18n.T("bridges.err_none_found"))}
		}
		if err := tornode.SaveBridgeLines(path, all); err != nil {
			return bridgesDoneMsg{lines: lines, err: errors.New(i18n.T("bridges.err_save", err))}
		}
		lines = append(lines, strings.TrimSpace(i18n.T("bridges.saved_count", len(all), path)))
		return bridgesDoneMsg{lines: lines}
	}
}

// mergeBridgesFromQR adds the bridge lines read from a QR to the saved
// ones.
func (m *model) mergeBridgesFromQR(text string) tea.Cmd {
	added, total, err := tornode.MergeBridgeLines(m.bridgesPath, text)
	if err != nil {
		return consoleErrTab(m.consoleIdx, styleErr.Render(err.Error()))
	}
	m.appendToConsole(styleMeta.Render(strings.TrimSpace(i18n.T("bridges.added_from_qr", added, total, m.bridgesPath))), false)
	m.connStep = connMenu
	m.refreshViewport()
	return nil
}

// startConnect asks the caller to connect with the saved choice.
func (m *model) startConnect() tea.Cmd {
	m.connStep = connIdle
	if m.connectFn == nil {
		return nil
	}
	m.connecting = true
	fn := m.connectFn
	return func() tea.Msg {
		fn()
		return nil
	}
}

// updateConnPopup handles the keys of the connection popup; handled is
// false when it is closed.
func (m *model) updateConnPopup(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if m.connStep == connIdle || m.interfaceLocked {
		return false, nil
	}
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return false, nil
	}
	if keyMsg.Type == tea.KeyEsc || keyMsg.Type == tea.KeyCtrlC {
		if m.connStep == connMenu {
			m.connStep = connIdle
		} else {
			m.connStep = connMenu
		}
		return true, nil
	}
	cfg := m.netConfig()
	isTor := cfg.Net != string(transport.KindI2P)
	saved := m.bridgesSaved()
	key := strings.ToLower(keyMsg.String())
	switch m.connStep {
	case connAddSource:
		switch key {
		case "f":
			m.connStep, m.qrForBridges = connIdle, true
			return true, m.openQRFileBrowser()
		case "c":
			m.connStep, m.qrForBridges = connIdle, true
			return true, m.cmdReadQRCamera()
		}
		return true, nil
	case connRemoveConfirm:
		if key == strings.ToLower(i18n.T("common.yes")) || key == "y" {
			m.connStep = connMenu
			if err := os.Remove(m.bridgesPath); err != nil {
				return true, consoleErrTab(m.consoleIdx, styleErr.Render(i18n.T("bridges.err_remove", err)))
			}
			m.appendToConsole(styleMeta.Render(i18n.T("bridges.removed")), false)
			return true, m.updateNet(func(c *config.Config) error {
				c.BridgesEnabled = false
				return nil
			})
		}
		m.connStep = connMenu
		return true, nil
	}
	if keyMsg.Type == tea.KeyEnter {
		return true, m.startConnect()
	}
	switch {
	case key == "r":
		next := string(transport.KindI2P)
		if !isTor {
			next = string(transport.KindTor)
		}
		return true, m.updateNet(func(c *config.Config) error {
			c.Net = next
			return nil
		})
	case key == "b" && isTor && saved > 0:
		return true, m.updateNet(func(c *config.Config) error {
			c.BridgesEnabled = !c.BridgesEnabled
			return nil
		})
	case key == "t" && isTor && saved > 0 && cfg.BridgesEnabled:
		return true, m.updateNet(func(c *config.Config) error {
			c.BridgeDefault, c.BridgeFallback = c.BridgeFallback, c.BridgeDefault
			return nil
		})
	case key == "g" && isTor:
		m.appendToConsole(styleMeta.Render(i18n.T("tui.bridges_downloading")), false)
		m.refreshViewport()
		return true, m.downloadBridgesCmd()
	case key == "a" && isTor:
		m.connStep = connAddSource
	case key == "x" && isTor && saved > 0:
		m.connStep = connRemoveConfirm
	case key == "i":
		m.connStep = connIdle
		return true, m.cmdIndoorSync()
	}
	return true, nil
}

// renderConnPopup draws the connection popup; ok is false when it is
// closed.
func (m model) renderConnPopup() (string, bool) {
	if m.connStep == connIdle {
		return "", false
	}
	cfg := m.netConfig()
	isTor := cfg.Net != string(transport.KindI2P)
	saved := m.bridgesSaved()
	var sb strings.Builder
	sb.WriteString(stylePaletteSel.Render(i18n.T("tui.conn_title")) + "\n")
	switch m.connStep {
	case connAddSource:
		sb.WriteString("\n" + strings.TrimSpace(i18n.T("cli.preconnect_add_source")) + "\n\n")
		sb.WriteString(styleMeta.Render(i18n.T("tui.conn_back_hint")))
		return m.renderBoxPopup(sb.String()), true
	case connRemoveConfirm:
		sb.WriteString("\n" + strings.TrimSpace(i18n.T("bridges.remove_all_prompt", m.bridgesPath)) + "\n\n")
		sb.WriteString(styleMeta.Render(i18n.T("tui.conn_back_hint")))
		return m.renderBoxPopup(sb.String()), true
	}
	netName := "Tor"
	if !isTor {
		netName = "I2P"
	}
	if isTor {
		state := i18n.T("cli.preconnect_bridges_off")
		switch {
		case saved == 0:
			state = i18n.T("cli.preconnect_bridges_none")
		case cfg.BridgesEnabled:
			state = i18n.T("cli.preconnect_bridges_on", cfg.BridgeDefault, cfg.BridgeFallback)
		}
		sb.WriteString(strings.TrimSpace(i18n.T("cli.preconnect_status", netName, state)) + "\n\n")
	} else {
		sb.WriteString(strings.TrimSpace(i18n.T("cli.preconnect_status_i2p", netName)) + "\n\n")
	}
	opts := []string{i18n.T("cli.preconnect_opt_net")}
	if isTor {
		if saved > 0 {
			opts = append(opts, i18n.T("cli.preconnect_opt_bridges"))
			if cfg.BridgesEnabled {
				opts = append(opts, i18n.T("tui.conn_opt_swap"))
			}
		}
		opts = append(opts, i18n.T("cli.preconnect_opt_get"), i18n.T("cli.preconnect_opt_add"))
		if saved > 0 {
			opts = append(opts, i18n.T("cli.preconnect_opt_remove"))
		}
	}
	opts = append(opts, i18n.T("cli.preconnect_opt_indoor"), i18n.T("cli.preconnect_opt_connect"), i18n.T("tui.conn_opt_offline"))
	sb.WriteString(strings.Join(opts, "\n"))
	return m.renderBoxPopup(sb.String()), true
}

// openQRFileBrowser opens the file browser of /cnt-read-qrcode on the
// start folder.
func (m *model) openQRFileBrowser() tea.Cmd {
	dir := startDirForFileBrowser()
	entries, err := listDir(dir)
	if err != nil {
		m.qrForBridges = false
		return consoleErrTab(m.consoleIdx, styleErr.Render(fmt.Sprintf(i18n.T("tui.generic_error"), err.Error())))
	}
	m.qrFileMode = true
	m.qrFileDir = dir
	m.qrFileEntries = entries
	m.qrFileIdx = 0
	m.qrFileFilter = ""
	m.qrFileSelected = nil
	return nil
}
