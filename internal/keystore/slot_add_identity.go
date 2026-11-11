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
	"errors"

	"neutrino/internal/i18n"
)

// AddRealIdentity adds a brand-new real identity to the same file,
// sharing u's password_file, under newPasswordIdentity, consuming one
// index of the file's slot pool (DeviceSection.SlotPool). newIdentity
// is the already-constructed Keystore content (username, keys, etc.);
// this call fills in its slot-model bookkeeping (ContactPendingIdx,
// DuressAccess) and seals it and the updated devices section into u's
// container, in memory, the caller still must call u.SaveSlot(path)
// afterward to persist both together.
func (u *UnlockedSlot) AddRealIdentity(newPasswordIdentity string, newIdentity *Keystore) (idx int, newKi []byte, err error) {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	duressKi, err := OpenDuressAccess(u.Ki, u.Identity.DuressAccess)
	if err != nil {
		return 0, nil, err
	}
	if u.DevicesKey == nil {
		return 0, nil, errors.New(i18n.T("keystore.err_no_noise_slot"))
	}
	d, size, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return 0, nil, err
	}
	idx, newKi, updatedPool, err := u.Container.AddRealIdentity(u.PasswordFile, newPasswordIdentity, d.SlotPool)
	if err != nil {
		return 0, nil, err
	}
	d.SlotPool = updatedPool
	sec, _, err := sealDevicesSection(u.DevicesKey, d, size)
	if err != nil {
		return 0, nil, err
	}
	u.Container.Devices = sec

	duressAccess, err := SealDuressAccess(newKi, duressKi)
	if err != nil {
		return 0, nil, err
	}
	newIdentity.DuressAccess = duressAccess
	if newIdentity.SettingsAccess, err = SealSettingsAccess(newKi, u.SettingsKey); err != nil {
		return 0, nil, err
	}
	if newIdentity.DevicesAccess, err = SealSettingsAccess(newKi, u.DevicesKey); err != nil {
		return 0, nil, err
	}
	newIdentity.DeviceID = append([]byte(nil), u.Identity.DeviceID...)
	newIdentity.DeviceLabel = u.Identity.DeviceLabel
	newIdentity.ContactPendingIdx = newGrowthPool(0)
	newIdentity.Contacts = append([]Contact{{}}, newIdentity.Contacts...)
	plain, err := realSlotPlain(newIdentity)
	if err != nil {
		return 0, nil, err
	}
	if err := sealSlotContent(&u.Container.Slots[idx], newKi, plain); err != nil {
		return 0, nil, err
	}
	return idx, newKi, nil
}
