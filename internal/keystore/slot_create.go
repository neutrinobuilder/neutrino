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
	"bytes"
	"encoding/json"
	"errors"
	"sync"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// CreateFile creates a brand new N-slot keystore file at path: real
// (already constructed, e.g. via New()) under passwordFile+
// realPasswordIdentity, duress (also already constructed, own chosen
// username included) under passwordFile+duressPasswordIdentity, and
// one noise placeholder. Fills in the slot-model bookkeeping on
// both (ContactPendingIdx, DuressAccess, SettingsAccess,
// DevicesAccess, duress's decoy SlotPendingNoise) before sealing them,
// and creates the file-level devices section from real.DeviceID and
// real.DeviceLabel, holding the real slot pool (devices_section.go). The caller does not need to set
// these itself. settingsPayload is the initial content of the file-level
// encrypted settings section (settings_section.go). netPassword seals
// this device's network key (net_key.go); it must differ from the other
// three passwords.
//
// Returns the resulting UnlockedSlot for real, ready for the caller to
// keep using this session exactly as if it had just been loaded from
// disk via LoadAndUnlock.
func CreateFile(path, passwordFile, realPasswordIdentity, duressPasswordIdentity, netPassword string, real, duress *Keystore, settingsPayload []byte) (*UnlockedSlot, error) {
	if netPassword == passwordFile || netPassword == realPasswordIdentity || netPassword == duressPasswordIdentity {
		return nil, errors.New(i18n.T("keystore.err_net_password_reused"))
	}
	c, realIdx, duressIdx, realKi, duressKi, pool, err := newSlotContainer(passwordFile, realPasswordIdentity, duressPasswordIdentity)
	if err != nil {
		return nil, err
	}
	defer clear(duressKi)

	if real.mu == nil {
		real.mu = &sync.Mutex{}
	}
	real.ContactPendingIdx = newGrowthPool(0)
	real.Contacts = append([]Contact{{}}, real.Contacts...)
	duressAccess, err := SealDuressAccess(realKi, duressKi)
	if err != nil {
		return nil, err
	}
	real.DuressAccess = duressAccess

	duress.IsDuress = true
	duress.ContactPendingIdx = newGrowthPool(0)
	duress.Contacts = append([]Contact{{}}, duress.Contacts...)
	noiseAccess, err := RandomDuressAccessField()
	if err != nil {
		return nil, err
	}
	duress.DuressAccess = noiseAccess

	settingsKey, err := newSlotKi()
	if err != nil {
		return nil, err
	}
	if real.SettingsAccess, err = SealSettingsAccess(realKi, settingsKey); err != nil {
		return nil, err
	}
	if duress.SettingsAccess, err = SealSettingsAccess(duressKi, settingsKey); err != nil {
		return nil, err
	}
	if c.Settings, err = sealSettingsSection(settingsKey, settingsPayload); err != nil {
		return nil, err
	}
	devicesKey, err := newSlotKi()
	if err != nil {
		return nil, err
	}
	if real.DevicesAccess, err = SealSettingsAccess(realKi, devicesKey); err != nil {
		return nil, err
	}
	if duress.DevicesAccess, err = randomDevicesAccessField(); err != nil {
		return nil, err
	}
	devices, err := newDeviceSection(real.DeviceID, real.DeviceLabel)
	if err != nil {
		return nil, err
	}
	devices.SlotPool = pool
	if err := devices.sealNetKey(netPassword); err != nil {
		return nil, err
	}
	if err := devices.adoptBackup(real, netPassword); err != nil {
		return nil, err
	}
	if c.Devices, _, err = sealDevicesSection(devicesKey, devices, 0); err != nil {
		return nil, err
	}
	duress.SlotPendingNoise = newGrowthPool(pool.Pending[len(pool.Pending)-1])

	realPlain, err := realSlotPlain(real)
	if err != nil {
		return nil, err
	}
	if err := sealSlotContent(&c.Slots[realIdx], realKi, realPlain); err != nil {
		return nil, err
	}

	duressPlain, err := json.Marshal(duress)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_marshal", err))
	}
	if err := sealSlotContent(&c.Slots[duressIdx], duressKi, duressPlain); err != nil {
		return nil, err
	}

	if err := WriteSlotContainer(path, c); err != nil {
		return nil, err
	}
	return &UnlockedSlot{Container: c, Idx: realIdx, ki: newVaultBytes(realKi), Identity: real, passwordFile: vaultString(passwordFile), passwordIdentity: vaultString(realPasswordIdentity), settingsKey: newVaultBytes(settingsKey), devicesKey: newVaultBytes(devicesKey)}, nil
}

// adoptBackup makes the device born from real's backup a sibling of the
// device that made it: takes the backup's sibling entries as already
// admitted, in the order the origin holds them, with itself last;
// endorses its own entry with the backup's invitation, which counts as
// the origin's endorsement; endorses with its own network key (opened
// with netPassword) the members already valid; and queues its
// introduction to the origin and to every other device of the backup
// that hosts the identity (KnownDevices). It enters to confirm when the
// network needs more endorsements than the origin's. A no-op for a
// keystore not restored from a backup with siblings, or whose
// invitation was not opened with the origin's network password
// (OpenBackupInvite): the device then stays out of the sibling network.
func (d *DeviceSection) adoptBackup(real *Keystore, netPassword string) error {
	iv := real.backupInvite
	if len(real.backupSiblings) == 0 || iv == nil || iv.key == nil || !bytes.Equal(iv.IssuerID, real.backupSiblings[0].DeviceID) {
		return nil
	}
	d.adoptOrder(real.backupSiblings, true)
	_, _, _ = d.mergeSiblingEntries(real.backupSiblings, true, nil)
	origin := real.backupSiblings[0]
	d.Introduce = append(d.Introduce, append([]byte(nil), origin.DeviceID...))
	// Every other device of the backup hosting this identity too: the
	// first that answers admits this device even with the origin offline.
	for _, s := range real.backupSiblings[1:] {
		if real.hostsKnownDevice(s.DeviceID) {
			d.Introduce = append(d.Introduce, append([]byte(nil), s.DeviceID...))
		}
	}
	if key, err := keymodel.HybridSignerFromSeed(iv.key); err == nil {
		c := d.ownMemberCert()
		c.EndorseByInvite(origin.Device.ID(), iv.Cert, key)
		d.OwnEndorsements = c.Endorsements
	}
	signer, err := d.netSigner(netPassword)
	if err != nil {
		return err
	}
	d.signAll(signer)
	return nil
}
