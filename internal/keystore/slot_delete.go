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

package keystore

import (
	"neutrino/internal/keymodel"
)

// LocalIdentityStatus is what /sec-del-local-identity tells the user
// before deleting the open identity from this device.
type LocalIdentityStatus struct {
	// Last: no other real identity is left in the file, so the file and
	// its devices section are of no further use. Always true for the
	// decoy session, whose file holds no other identity.
	Last bool
	// OnlyDevice: no other device is valid in the identity, so after the
	// deletion only its 24 words remain.
	OnlyDevice bool
}

// LocalIdentityStatus returns the open identity's LocalIdentityStatus.
// The real identities are the slots neither pending in the growth pool
// nor the decoy's.
func (u *UnlockedSlot) LocalIdentityStatus() LocalIdentityStatus {
	if u.Identity.IsDuress {
		return LocalIdentityStatus{Last: true, OnlyDevice: true}
	}
	var st LocalIdentityStatus
	if d, ok := u.Devices(); ok {
		u.Container.mu.Lock()
		n := len(u.Container.Slots)
		u.Container.mu.Unlock()
		st.Last = n-len(d.SlotPool.Pending)-1 <= 1
	} else {
		st.Last = true
	}
	sum := u.Identity.OwnSummaryNow()
	others := sum.Valid
	if sum.Mine == keymodel.Valid || sum.Mine == keymodel.Contested {
		others--
	}
	st.OnlyDevice = others <= 0
	return st
}

// DeleteOwnSlot overwrites this session's own slot with fresh random
// bytes of the same size, puts its index back at the end of the growth
// pool, as a deleted contact's index goes back to its own pool, and
// writes the file. Every later save through u is refused.
func (u *UnlockedSlot) DeleteOwnSlot(path string) error {
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if err := randomizeSlot(&u.Container.Slots[u.Idx]); err != nil {
			return false, err
		}
		d.SlotPool.Pending = append(d.SlotPool.Pending, u.Idx)
		u.obliterated = true
		return true, nil
	})
	return err
}
