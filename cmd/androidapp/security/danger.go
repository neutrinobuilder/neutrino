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

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/knock"
	"neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// SendMemberDanger delivers to device dev of member toPub of room groupID
// the report of n, a member in danger, with a member_danger knock posted
// directly to that device, as roomDangerCmds in the TUI. The knock is
// sealed before returning; it is posted in the background, retried until
// the device answers or invite_queue_timeout passes (knock.PostSealed).
func SendMemberDanger(st *appstate.State, groupID string, toPub []byte, dev keymodel.DevicePub, n shared.DangerNotice) {
	if st.KS == nil || st.Transport == nil {
		return
	}
	addr, body, err := st.KS.SealMemberDanger(groupID, toPub, dev, n)
	if err != nil {
		return
	}
	dial := st.Transport.DialContext
	go func() {
		if err := knock.PostSealed(context.Background(), dial, addr, body); err != nil {
			client.Dbg("member_danger: not delivered to %s: %v", addr, err)
		}
	}()
}
