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
	"encoding/json"
	"errors"

	"neutrino/internal/i18n"
)

// AddRestoredIdentity adds restored, an identity rebuilt from its 24
// words (ImportFromMnemonic or ImportFromBackupFile), to u's file under
// newPasswordIdentity, through AddRealIdentity like a brand-new one:
// one noise slot from the pool, K_settings, K_devices and DuressAccess
// in the new slot, this device's network password netPassword. The
// backup's siblings and invitation are ignored: this device already
// belongs to its own sibling network. The backup's address book then
// enters the new slot through AddMirroredContacts, each contact with
// its decoy mirror built by fakeContact, and the file is written.
//
// The new slot shares u's container in memory; when u is the decoy
// session its own address book is reloaded from the container, which
// now holds the mirrors.
func (u *UnlockedSlot) AddRestoredIdentity(path, newPasswordIdentity, netPassword string, restored *Keystore, fakeContact func(existingFirstNames map[string]bool) Contact) error {
	if !u.PasswordIdentityAvailable(newPasswordIdentity) {
		return errors.New(i18n.T("keystore.err_identity_password_collision"))
	}
	contacts := restored.TakeLiveContacts()
	idx, newKi, err := u.AddRealIdentity(newPasswordIdentity, netPassword, restored)
	if err != nil {
		restored.Contacts = contacts
		return err
	}
	if err := u.SaveSlot(path); err != nil {
		return err
	}
	settingsKey, err := OpenSettingsAccess(newKi, restored.SettingsAccess)
	if err != nil {
		return err
	}
	devicesKey, err := OpenSettingsAccess(newKi, restored.DevicesAccess)
	if err != nil {
		return err
	}
	n := &UnlockedSlot{Container: u.Container, Idx: idx, ki: newVaultBytes(newKi), Identity: restored, passwordIdentity: vaultString(newPasswordIdentity), settingsKey: newVaultBytes(settingsKey), devicesKey: newVaultBytes(devicesKey)}
	u.withPasswords("restored identity", func(file, _ string) { n.passwordFile = vaultString(file) })
	if err := n.RestoreAddressBook(path, contacts, fakeContact); err != nil {
		return err
	}
	if u.Identity.IsDuress {
		return u.reloadOwnContacts()
	}
	return nil
}

// reloadOwnContacts replaces u's in-memory address book with the one
// sealed in its slot, after another session sharing the container
// wrote into it.
func (u *UnlockedSlot) reloadOwnContacts() error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	var plain []byte
	err := u.withKi(func(ki []byte) (err error) {
		plain, err = openSlotContent(u.Container.Slots[u.Idx], ki)
		return err
	})
	if err != nil {
		return err
	}
	var on Keystore
	if err := json.Unmarshal(plain, &on); err != nil {
		return errors.New(i18n.T("keystore.err_parse_json", err))
	}
	u.Identity.mu.Lock()
	defer u.Identity.mu.Unlock()
	u.Identity.Contacts = on.Contacts
	u.Identity.ContactPendingIdx = on.ContactPendingIdx
	return nil
}
