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
// afterward to persist both together. The caller zeroes newKi once it
// no longer needs it.
//
// netPassword is this device's network password: from a real identity
// it must open the existing network key (ErrNetPassword otherwise).
// From the duress identity, whose session exists only once every other
// slot has been obliterated (othersObliterated), the previous devices
// section can no longer be opened by anyone: every slot but duress's
// own is noise, and the call replaces the section with a new one (new
// network key sealed under netPassword, no siblings, a pool over every
// other slot, the new identity's DeviceID), as on a newly created file.
func (u *UnlockedSlot) AddRealIdentity(newPasswordIdentity, netPassword string, newIdentity *Keystore) (idx int, newKi []byte, err error) {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	var duressKi, devicesKey []byte
	defer func() { clear(duressKi); clear(devicesKey) }()
	var d DeviceSection
	size := 0
	if u.Identity.IsDuress {
		if !u.othersObliterated {
			return 0, nil, errors.New(i18n.T("keystore.err_no_noise_slot"))
		}
		if netPassword == "" {
			return 0, nil, errors.New(i18n.T("keystore.err_net_password_empty"))
		}
		if netPassword == newPasswordIdentity || u.MatchesSessionPassword(netPassword) {
			return 0, nil, errors.New(i18n.T("keystore.err_net_password_reused"))
		}
		duressKi = u.ki.bytes()
		if devicesKey, err = newSlotKi(); err != nil {
			return 0, nil, err
		}
		if d, err = newDeviceSection(newIdentity.DeviceID, u.Identity.DeviceLabel); err != nil {
			return 0, nil, err
		}
		if err := d.sealNetKey(netPassword); err != nil {
			return 0, nil, err
		}
		d.SlotPool = growthPool{NextBatchSize: max(2, len(u.Container.Slots))}
		for i := range u.Container.Slots {
			if i != u.Idx {
				d.SlotPool.Pending = append(d.SlotPool.Pending, i)
			}
		}
		if len(d.SlotPool.Pending) == 0 {
			return 0, nil, errors.New(i18n.T("keystore.err_no_noise_slot"))
		}
		// The new section keeps the old one's size: the file shows no
		// change beyond the added slot.
		size = len(u.Container.Devices.Content) - gcmTagLen
	} else {
		if duressKi, err = u.openDuressAccess(); err != nil {
			return 0, nil, err
		}
		if !u.hasDevicesKey() {
			return 0, nil, errors.New(i18n.T("keystore.err_no_noise_slot"))
		}
		devicesKey = u.devicesKey.bytes()
		if d, size, err = openDevicesSection(devicesKey, u.Container.Devices); err != nil {
			return 0, nil, err
		}
		if _, err := d.netSigner(netPassword); err != nil {
			return 0, nil, err
		}
	}
	var updatedPool growthPool
	u.withPasswords("new identity", func(file, _ string) {
		idx, newKi, updatedPool, err = u.Container.AddRealIdentity(file, newPasswordIdentity, d.SlotPool)
	})
	if err != nil {
		return 0, nil, err
	}
	ki := newKi
	defer func() {
		if err != nil {
			clear(ki)
		}
	}()
	d.SlotPool = updatedPool
	sec, _, err := sealDevicesSection(devicesKey, d, size)
	if err != nil {
		return 0, nil, err
	}
	u.Container.Devices = sec
	if u.Identity.IsDuress {
		// Duress keeps its own copy of the file-level DeviceID.
		u.Identity.mu.Lock()
		u.Identity.DeviceID = append([]byte(nil), d.DeviceID...)
		u.Identity.mu.Unlock()
	}

	duressAccess, err := SealDuressAccess(newKi, duressKi)
	if err != nil {
		return 0, nil, err
	}
	newIdentity.DuressAccess = duressAccess
	if err = withVault(u.settingsKey, func(key []byte) (err error) {
		newIdentity.SettingsAccess, err = SealSettingsAccess(newKi, key)
		return err
	}); err != nil {
		return 0, nil, err
	}
	if newIdentity.DevicesAccess, err = SealSettingsAccess(newKi, devicesKey); err != nil {
		return 0, nil, err
	}
	newIdentity.DeviceID = append([]byte(nil), d.DeviceID...)
	newIdentity.DeviceLabel = d.DeviceLabel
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
