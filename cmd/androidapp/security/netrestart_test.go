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

package security

import (
	"context"
	"errors"
	"strings"
	"testing"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// restartTransport counts the restarts; hs is its H.S. state.
type restartTransport struct {
	fakeTransport
	calls int
	err   error
	hs    bool
}

func (r *restartTransport) Restart(context.Context) error { r.calls++; return r.err }
func (r *restartTransport) HSHealthy() bool               { return r.hs }

func consoleHas(st *appstate.State, s string) bool {
	for _, l := range st.ConsoleLines() {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// TestRestartNetwork: the restart runs on the transport, its outcome
// goes to the Console and the indicators are checked again; a failure is
// reported; on I2P it is not available.
func TestRestartNetwork(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	tr := &restartTransport{fakeTransport: fakeTransport{hasCircuits: true}, hs: true}
	st := &appstate.State{Ctx: context.Background(), Transport: tr, NetworkName: "Tor"}
	if err := RestartNetwork(st.Ctx, st); err != nil || tr.calls != 1 {
		t.Fatalf("restart: err %v, calls %d", err, tr.calls)
	}
	if !consoleHas(st, "Tor restarted, hidden service published again") || !st.TorOut() || !st.HSUp() {
		t.Fatal("outcome or indicators missing after the restart")
	}

	tr.err = errors.New("boom")
	if err := RestartNetwork(st.Ctx, st); err == nil || !consoleHas(st, "Tor restart failed: boom") {
		t.Fatal("a failed restart must be reported in the Console")
	}

	st.BeginNetRestart()
	if err := RestartNetwork(st.Ctx, st); err == nil || tr.calls != 2 {
		t.Fatal("a second restart must be refused while one runs")
	}
	st.EndNetRestart()

	i2p := &appstate.State{Ctx: context.Background(), Transport: tr, NetworkName: "I2P"}
	if err := RestartNetwork(i2p.Ctx, i2p); err == nil || tr.calls != 2 {
		t.Fatal("I2P must not restart")
	}
}
