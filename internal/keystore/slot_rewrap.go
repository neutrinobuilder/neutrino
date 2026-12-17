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
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"neutrino/internal/i18n"
)

// RewrapSlot changes slot idx's password combination without touching
// its content. ki is the slot's already-known raw content key, the
// caller is responsible for checking newPasswordIdentity doesn't
// collide with any other slot (passwordIdentityCollides) before
// calling this.
func RewrapSlot(c *slotContainer, idx int, ki []byte, newPasswordFile, newPasswordIdentity string) error {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return errors.New(i18n.T("keystore.err_salt", err))
	}
	wrapNonce := make([]byte, nonceLen)
	if _, err := rand.Read(wrapNonce); err != nil {
		return errors.New(i18n.T("keystore.err_nonce", err))
	}
	wrappedKi, err := aesgcmEncrypt(deriveSlotWrapKey(newPasswordFile, newPasswordIdentity, salt), wrapNonce, ki)
	if err != nil {
		return err
	}
	c.Slots[idx].Salt = salt
	c.Slots[idx].WrapNonce = wrapNonce
	c.Slots[idx].WrappedKi = wrappedKi
	return nil
}

// ChangePasswordIdentity is RewrapSlot applied to u's own slot under
// u's password_file and newPasswordIdentity, which replaces the one u
// keeps.
func (u *UnlockedSlot) ChangePasswordIdentity(newPasswordIdentity string) error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	var err error
	u.withPasswords("change of the identity password", func(file, _ string) {
		err = u.withKi(func(ki []byte) error { return RewrapSlot(u.Container, u.Idx, ki, file, newPasswordIdentity) })
	})
	if err != nil {
		return err
	}
	u.passwordIdentity = vaultString(newPasswordIdentity)
	return nil
}

// MatchesPasswordIdentity reports, in constant time, whether candidate
// is u's identity password (unlock of the interface lock, checks before
// showing the 24 words or choosing another password).
func (u *UnlockedSlot) MatchesPasswordIdentity(candidate string) bool {
	ok := false
	u.withPasswords("identity password check", func(_, identity string) {
		ok = candidate != "" && identity != "" && subtle.ConstantTimeCompare([]byte(candidate), []byte(identity)) == 1
	})
	return ok
}

// MatchesSessionPassword reports, in constant time, whether candidate
// is u's file password or identity password.
func (u *UnlockedSlot) MatchesSessionPassword(candidate string) bool {
	ok := false
	u.withPasswords("password reuse check", func(file, identity string) {
		c := []byte(candidate)
		ok = subtle.ConstantTimeCompare(c, []byte(file))|subtle.ConstantTimeCompare(c, []byte(identity)) == 1
	})
	return ok
}

// withPasswords opens u's file and identity passwords for op and passes
// them to fn.
func (u *UnlockedSlot) withPasswords(op string, fn func(file, identity string)) {
	noteSecret("passwords", op)
	var file, identity string
	u.passwordFile.open(func(b []byte) { file = string(b) })
	u.passwordIdentity.open(func(b []byte) { identity = string(b) })
	fn(file, identity)
}

// vaultString moves s into the vault.
func vaultString(s string) vaultBytes {
	return newVaultBytes([]byte(s))
}

// VerifyPasswordIdentity reports whether candidate (combined with u's
// own, already-known password_file) still opens u's own slot, used to
// confirm the "old password" step of a password change without
// needing to re-read the file from disk.
func (u *UnlockedSlot) VerifyPasswordIdentity(candidate string) bool {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	ok := false
	u.withPasswords("old identity password check", func(file, _ string) {
		_, ok = unwrapKi(u.Container.Slots[u.Idx], file, candidate)
	})
	return ok
}

// PasswordIdentityAvailable reports whether candidate (combined with
// u's own password_file) is still free to assign to u's own slot, it
// doesn't already open ANY slot in the container (see
// passwordIdentityCollides, which login would otherwise find
// ambiguous).
func (u *UnlockedSlot) PasswordIdentityAvailable(candidate string) bool {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	free := false
	u.withPasswords("new identity password check", func(file, _ string) {
		free = !passwordIdentityCollides(u.Container.Slots, file, candidate)
	})
	return free
}

// RewrapDuress rewraps the duress slot's K_i, reached through
// u.Identity.DuressAccess (duress's current password is never needed),
// under u's password_file and newPasswordIdentity. The caller saves.
func (u *UnlockedSlot) RewrapDuress(newPasswordIdentity string) error {
	duressKi, err := u.openDuressAccess()
	if err != nil {
		return err
	}
	defer clear(duressKi)
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	duressIdx, ok := FindSlotByKi(u.Container, duressKi)
	if !ok {
		return errors.New(i18n.T("keystore.err_duress_slot_not_found"))
	}
	u.withPasswords("decoy password change", func(file, _ string) {
		err = RewrapSlot(u.Container, duressIdx, duressKi, file, newPasswordIdentity)
	})
	return err
}
