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
	"fmt"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// RestartNetwork restarts Tor and publishes the hidden services again,
// without leaving the app, as /net-tor-restart on desktop: out, in and
// H.S. stay red until the new process is up, then they are checked
// again at once. Blocks until the restart ends; the outcome goes to the
// Console and to the network log.
func RestartNetwork(ctx context.Context, st *appstate.State) error {
	if st.Transport == nil || st.NetKind() == transport.KindI2P {
		err := errors.New(i18n.T("transport.err_restart_unsupported"))
		st.AppendConsoleError(err.Error())
		return err
	}
	if !st.BeginNetRestart() {
		err := errors.New(i18n.T("tui.tor_restart_running"))
		st.AppendConsoleError(err.Error())
		return err
	}
	defer st.EndNetRestart()
	st.SetTorOut(false)
	st.SetHSUp(false)
	st.ResetTorIn()
	st.FireNetworkTick()
	st.AppendConsoleEventNeutral(i18n.T("tui.tor_restart_start"))
	st.AppendNetworkLog(i18n.T("tui.tor_restart_start"))
	if err := st.Transport.Restart(ctx); err != nil {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.tor_restart_failed"), err))
		st.FireNetworkTick()
		return err
	}
	st.AppendConsoleEventNeutral(i18n.T("tui.tor_restart_done"))
	st.AppendNetworkLog(i18n.T("tui.tor_restart_done"))
	checkTorHealth(ctx, st)
	return nil
}
