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
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"neutrino/internal/i18n"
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
	if err := devices.adoptBackup(real, duress, netPassword); err != nil {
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
	return &UnlockedSlot{Container: c, Idx: realIdx, Ki: realKi, Identity: real, PasswordFile: passwordFile, PasswordIdentity: realPasswordIdentity, SettingsKey: settingsKey, DevicesKey: devicesKey}, nil
}

// adoptBackup makes the device born from real's backup a sibling of the
// device that made it: takes the backup's sibling entries as already
// admitted, signs its own entry with the backup's invitation, endorses
// the origin's entry with its own network key (opened with
// netPassword) and queues its introduction to the origin. A no-op for a
// keystore not restored from a backup with siblings.
func (d *DeviceSection) adoptBackup(real, duress *Keystore, netPassword string) error {
	if len(real.backupSiblings) == 0 {
		return nil
	}
	d.mergeSiblingEntries(real.backupSiblings, true, nil)
	origin := real.backupSiblings[0]
	d.Introduce = append(d.Introduce, append([]byte(nil), origin.DeviceID...))
	if iv := real.backupInvite; iv != nil && bytes.Equal(iv.IssuerID, origin.DeviceID) {
		if s, ok := iv.signer(); ok {
			own, err := ownSiblingEntry(*d, duress.NetworkIdentityPrivKey().Public().(ed25519.PublicKey), time.Now().UTC())
			if err != nil {
				return err
			}
			sig, sigMLDSA, err := s.Sign(entryMsg(own))
			if err != nil {
				return err
			}
			cert := iv.Cert
			en := Endorsement{SignerID: append([]byte(nil), iv.IssuerID...), Sig: sig, SigMLDSA: sigMLDSA, Invite: &cert}
			d.OwnEndorsements = append(d.OwnEndorsements, en)
			d.recordInviteUse(en, d.DeviceID)
		}
	}
	signer, err := d.netSigner(netPassword)
	if err != nil {
		return err
	}
	_, err = d.signAll(signer)
	return err
}
