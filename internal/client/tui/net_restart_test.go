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
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// TestNetTorRestart: /net-tor-restart turns out, in and H.S. red, refuses
// a second restart while one runs, reports the outcome in the Console
// and checks the indicators again; without a restart (I2P) it says so.
func TestNetTorRestart(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	calls := 0
	var fail error
	hs := true
	m := newModel(TUIParams{
		MyAddr:         "me.onion",
		HSPublished:    true,
		CheckCircuits:  func() bool { return true },
		CheckHS:        func() bool { return hs },
		RestartNetwork: func() error { calls++; return fail },
	})
	cmd := m.cmdNetTorRestart()
	if cmd == nil || !m.netRestarting || *m.torUp || *m.hsUp || m.torIn != nil {
		t.Fatal("indicators not red during the restart")
	}
	if c := m.cmdNetTorRestart(); c == nil || calls != 0 {
		t.Fatal("a second restart must be refused while one runs")
	}
	nm, probe := m.Update(cmd())
	m = nm.(model)
	if calls != 1 || m.netRestarting || probe == nil {
		t.Fatal("restart not run, or indicators not checked again")
	}
	nm, _ = m.Update(probe())
	m = nm.(model)
	if !*m.torUp || !*m.hsUp {
		t.Fatal("indicators not back to green after the restart")
	}
	if !consoleLinesContain(m.tabs[m.consoleIdx].lines, "Tor restarted, hidden service published again") {
		t.Fatal("outcome missing in the Console")
	}

	hs = false
	nm, _ = m.Update(m.probeTorSelf()())
	m = nm.(model)
	if *m.hsUp {
		t.Fatal("H.S. must follow the network node's state")
	}

	fail = errors.New("boom")
	cmd = m.cmdNetTorRestart()
	nm, errCmd := m.Update(cmd())
	m = nm.(model)
	if m.netRestarting || errCmd == nil {
		t.Fatal("a failed restart must end and report the error")
	}

	m2 := newModel(TUIParams{MyAddr: "me.b32.i2p"})
	if m2.cmdNetTorRestart() == nil || m2.netRestarting {
		t.Fatal("without a restart the command must only report it")
	}
}

// TestSelfProbeFailureLogged: a failed self-check is written in the Tor
// tab once while it fails the same way, again after a check got through.
func TestSelfProbeFailureLogged(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	m := newModel(TUIParams{MyAddr: "me.onion"})
	count := func() int {
		n, idx := 0, m.torTabIdx
		if idx < 0 {
			idx = m.consoleIdx // no Tor tab: appendToTor writes in the Console
		}
		for _, l := range m.tabs[idx].lines {
			if strings.Contains(l.text, "in: check toward our own address failed (attempt 1/1): boom") {
				n++
			}
		}
		return n
	}
	fail := selfProbeResultMsg{err: errors.New("boom")}
	for _, msg := range []tea.Msg{fail, fail} {
		nm, _ := m.Update(msg)
		m = nm.(model)
	}
	if count() != 1 {
		t.Fatalf("failure written %d times, want once", count())
	}
	for _, msg := range []tea.Msg{selfProbeResultMsg{}, fail} {
		nm, _ := m.Update(msg)
		m = nm.(model)
	}
	if count() != 2 {
		t.Fatal("a failure after a successful check must be written again")
	}
}

// TestTallDevicePopupScrolls: a device popup taller than the screen
// opens at its top with a mark below, PgDn and PgUp move it within its
// bounds, and the scroll resets once it closes.
func TestTallDevicePopupScrolls(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	m := newModel(TUIParams{})
	nm, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 12})
	m = nm.(model)
	var lines []string
	for i := 1; i <= 30; i++ {
		lines = append(lines, fmt.Sprintf("line%02d", i))
	}
	m.choice = &choiceAsk{key: "k", text: strings.Join(lines, "\n"), options: []string{"yes", "later"}}
	view := m.View()
	if !strings.Contains(view, "line01") || strings.Contains(view, "line30") || !strings.Contains(view, "more below (PgDn)") {
		t.Fatalf("not opened at the top:\n%s", view)
	}
	for i := 0; i < 100; i++ {
		nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
		m = nm.(model)
	}
	if m.tallScroll != m.tallScrollMax() {
		t.Fatalf("scroll %d past its bound %d", m.tallScroll, m.tallScrollMax())
	}
	view = m.View()
	if strings.Contains(view, "line01") || !strings.Contains(view, "later") || !strings.Contains(view, "more above (PgUp)") {
		t.Fatalf("bottom not reached:\n%s", view)
	}
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	m = nm.(model)
	if m.tallScroll != m.tallScrollMax()-1 {
		t.Fatal("PgUp did not move up")
	}
	m.choice = nil
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = nm.(model)
	if m.tallScroll != 0 {
		t.Fatal("scroll not reset after the popup closed")
	}
}

// TestSelfProbeKnockNon202: an answer other than 202 is a failed
// self-check, reported with its code.
func TestSelfProbeKnockNon202(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	m := newModel(TUIParams{MyAddr: "me.onion"})
	m.myIdentityPub = make(ed25519.PublicKey, ed25519.PublicKeySize)
	m.sealKnockFn = func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "sealed", nil }
	m.dialTor = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	m.selfKnockTimeout = 5 * time.Second
	msg, ok := m.probeSelfKnock()().(selfProbeResultMsg)
	if !ok || msg.err == nil || msg.err.Error() != "HTTP 429" {
		t.Fatalf("got %#v, want HTTP 429", msg)
	}
}
