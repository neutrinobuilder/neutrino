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
	"net"
	"os"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

// offlineModel is an interface started before the network, with the
// saved network choice in cfg.
func offlineModel(t *testing.T, cfg *config.Config, connect, disconnect func()) (model, chan NetEvent) {
	t.Helper()
	i18n.SetActive(i18n.LangEN)
	events := make(chan NetEvent, 4)
	m := newModel(TUIParams{
		NetEvents:     events,
		Connect:       connect,
		Disconnect:    disconnect,
		OpenConnPopup: true,
		Settings:      func() config.Config { return *cfg },
		UpdateNetConfig: func(change func(*config.Config) error) error {
			return change(cfg)
		},
		BridgesPath: t.TempDir() + "/tor_bridges",
	})
	return m, events
}

// runResult runs cmd and feeds its message back into the model.
func runResult(m model, cmd tea.Cmd) model {
	if cmd == nil {
		return m
	}
	if msg := cmd(); msg != nil {
		nm, _ := m.Update(msg)
		return nm.(model)
	}
	return m
}

// TestOfflineRefusesNetworkCommands: before the connection a network
// command answers "not connected", a local one runs.
func TestOfflineRefusesNetworkCommands(t *testing.T) {
	cfg := config.Config{Net: "tor"}
	m, _ := offlineModel(t, &cfg, nil, nil)
	m.connStep = connIdle
	m = runResult(m, m.handleInput("/grp-invite bob"))
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "not connected: use /net-connect") {
		t.Fatal("a network command must be refused before the connection")
	}
	id := func(name string) client.CmdID {
		v, _ := i18n.ResolveCommand(name)
		return v
	}
	if !client.NeedsNetwork(id("/grp-invite")) || client.NeedsNetwork(id("/dev-list")) || client.NeedsNetwork(id("/sec-backup")) || client.NeedsNetwork(id("/dev-remove")) {
		t.Fatal("wrong split between local and network commands")
	}
	legacy := newModel(TUIParams{})
	if legacy.offline() {
		t.Fatal("an interface started after the network is never offline")
	}
}

// TestConnPopupChoices: the popup opens at start, r changes the network,
// Enter asks the connection, Esc leaves it without network.
func TestConnPopupChoices(t *testing.T) {
	cfg := config.Config{Net: "tor"}
	connected := false
	m, _ := offlineModel(t, &cfg, func() { connected = true }, nil)
	if _, ok := m.renderConnPopup(); !ok {
		t.Fatal("the connection popup must open at start")
	}
	key := func(k tea.KeyMsg) tea.Cmd {
		t.Helper()
		handled, cmd := m.updateConnPopup(k)
		if !handled {
			t.Fatal("key not handled by the popup")
		}
		return cmd
	}
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if cfg.Net != "i2p" {
		t.Fatalf("r: net = %q, want i2p", cfg.Net)
	}
	key(tea.KeyMsg{Type: tea.KeyEsc})
	if m.connStep != connIdle || connected {
		t.Fatal("Esc must close the popup without connecting")
	}
	m = runResult(m, m.handleInput("/net-connect"))
	if m.connStep != connMenu {
		t.Fatal("/net-connect must reopen the popup")
	}
	cmd := key(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		cmd()
	}
	if !connected || !m.connecting || m.connStep != connIdle {
		t.Fatal("Enter must ask the connection")
	}
}

// TestNetAttachDetach: the attached network enables the network
// commands; /net-disconnect closes the rooms, asks the caller to stop
// the network and refuses them again; a probe of the earlier connection
// is dropped.
func TestNetAttachDetach(t *testing.T) {
	cfg := config.Config{Net: "tor"}
	stopped := false
	m, _ := offlineModel(t, &cfg, nil, func() { stopped = true })
	m.connStep = connIdle
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	nm, _ := m.Update(netEventMsg{ev: NetEvent{Attach: &NetAttach{NetworkName: "Tor", DialTor: dial, MyAddr: "me.onion", HSPublished: true}}})
	m = nm.(model)
	if !m.connected || m.offline() || m.myAddr != "me.onion" || m.hsUp == nil || !*m.hsUp {
		t.Fatal("attach did not take the network")
	}
	gen := m.netGen
	m.tabs = append(m.tabs, &roomTab{name: "room", groupID: "g1"})
	m = runResult(m, m.handleInput("/net-disconnect"))
	if !stopped || m.connected || !m.offline() || m.dialTor != nil || m.myAddr != "" {
		t.Fatal("/net-disconnect did not drop the network")
	}
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "disconnected: Tor/I2P stopped, rooms closed") {
		t.Fatal("/net-disconnect must say so in Console")
	}
	for _, tab := range m.tabs {
		if tab.groupID != "" {
			t.Fatal("/net-disconnect must close the rooms")
		}
	}
	if nm, cmd := m.Update(tickTorProbeMsg{gen: gen}); cmd != nil {
		_ = nm
		t.Fatal("a probe of the earlier connection must be dropped")
	}
}

// TestConnPopupBridges: with saved bridges b turns them on and off, t
// swaps the two types, x asks and removes them; on I2P the bridge
// choices are refused; i leaves the popup for the indoor sync.
func TestConnPopupBridges(t *testing.T) {
	cfg := config.Default()
	cfg.Net = "tor"
	m, _ := offlineModel(t, &cfg, nil, nil)
	key := func(r rune) {
		t.Helper()
		if handled, _ := m.updateConnPopup(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}); !handled {
			t.Fatalf("%c not handled by the popup", r)
		}
	}
	key('b')
	if cfg.BridgesEnabled {
		t.Fatal("b turned bridges on with no saved bridges")
	}
	const lines = "obfs4 1.2.3.4:443 FP cert=x iat-mode=0\nwebtunnel 5.6.7.8:443 FP url=https://x\n"
	if err := os.WriteFile(m.bridgesPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	key('b')
	if !cfg.BridgesEnabled {
		t.Fatal("b did not turn the saved bridges on")
	}
	def, fb := cfg.BridgeDefault, cfg.BridgeFallback
	key('t')
	if cfg.BridgeDefault != fb || cfg.BridgeFallback != def {
		t.Fatalf("t did not swap the types: default=%q fallback=%q", cfg.BridgeDefault, cfg.BridgeFallback)
	}
	key('b')
	if cfg.BridgesEnabled {
		t.Fatal("b did not turn bridges off")
	}

	cfg.Net = "i2p"
	key('b')
	key('x')
	if cfg.BridgesEnabled || m.connStep != connMenu {
		t.Fatal("bridge choices accepted on I2P")
	}
	cfg.Net = "tor"

	cfg.BridgesEnabled = true
	key('x')
	if m.connStep != connRemoveConfirm {
		t.Fatal("x must ask before removing")
	}
	key('y')
	if _, err := os.Stat(m.bridgesPath); !os.IsNotExist(err) {
		t.Fatalf("x did not remove the saved bridges: %v", err)
	}
	if cfg.BridgesEnabled {
		t.Fatal("removing the saved bridges left them in use")
	}

	key('i')
	if m.connStep != connIdle {
		t.Fatal("i must leave the popup for the indoor sync")
	}
}
