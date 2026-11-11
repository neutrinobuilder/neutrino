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

package devicenet

import (
	"encoding/hex"
	"errors"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// RotationQuorum counts the siblings of u's devices section and how
// many of them dc reached since it started (a heartbeat sent by this
// device and answered with no remote_nuke command for it). dc nil
// reached none.
func RotationQuorum(dc *Channel, u *keystore.UnlockedSlot) (reached, total int) {
	d, ok := u.Devices()
	if !ok {
		return 0, 0
	}
	total = len(d.Siblings)
	if dc == nil {
		return 0, total
	}
	dc.answeredMu.Lock()
	defer dc.answeredMu.Unlock()
	for _, s := range d.Siblings {
		if dc.reached[hex.EncodeToString(s.DeviceID)] {
			reached++
		}
	}
	return reached, total
}

// CheckRotationQuorum allows a rotation of the relationship keys only
// once dc reached more than half of u's siblings: a remote_nuke command
// waiting for this device at a sibling arrives before the rotation,
// which would otherwise make the revocation certificates the siblings
// hold useless. Without siblings there is nothing to wait for.
func CheckRotationQuorum(dc *Channel, u *keystore.UnlockedSlot) error {
	reached, total := RotationQuorum(dc, u)
	if total == 0 {
		return nil
	}
	needed := total/2 + 1
	if reached >= needed {
		return nil
	}
	return errors.New(i18n.T("tui.err_rotation_quorum", reached, total, needed))
}
