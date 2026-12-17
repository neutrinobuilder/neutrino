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
	"encoding/binary"
	"errors"

	"neutrino/internal/i18n"
)

// settingsSectionPlainSize is the fixed plaintext size of the settings
// section: a 4-byte big-endian length prefix, the settings payload, then
// random padding up to this size. The ciphertext length is therefore
// identical for every file and every content, it never reveals how much
// was configured.
const settingsSectionPlainSize = 16 * 1024

// settingsSection is the file's single encrypted settings section,
// outside every slot: AES-256-GCM(K_settings, length ‖ payload ‖
// padding). K_settings is reachable only through a slot's own
// SettingsAccess (real identities and duress), never from
// password_file alone, so the section is never an oracle for verifying
// password_file separately from password_identity.
type settingsSection struct {
	Nonce   []byte `json:"nonce"`
	Content []byte `json:"content"`
}

// sealSettingsSection encrypts payload under key into a fixed-size
// section.
func sealSettingsSection(key, payload []byte) (settingsSection, error) {
	if len(payload) > settingsSectionPlainSize-4 {
		return settingsSection{}, errors.New(i18n.T("keystore.err_settings_too_large", len(payload), settingsSectionPlainSize-4))
	}
	plain := make([]byte, settingsSectionPlainSize)
	binary.BigEndian.PutUint32(plain[:4], uint32(len(payload)))
	copy(plain[4:], payload)
	if _, err := rand.Read(plain[4+len(payload):]); err != nil {
		return settingsSection{}, errors.New(i18n.T("keystore.err_slot_random", err))
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return settingsSection{}, errors.New(i18n.T("keystore.err_nonce", err))
	}
	ct, err := aesgcmEncrypt(key, nonce, plain)
	if err != nil {
		return settingsSection{}, err
	}
	return settingsSection{Nonce: nonce, Content: ct}, nil
}

// openSettingsSection decrypts s under key and returns the payload
// without its length prefix and padding.
func openSettingsSection(key []byte, s settingsSection) ([]byte, error) {
	if len(s.Nonce) != nonceLen {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	plain, err := aesgcmDecrypt(key, s.Nonce, s.Content)
	if err != nil || len(plain) < 4 {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	n := binary.BigEndian.Uint32(plain[:4])
	if int(n) > len(plain)-4 {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return plain[4 : 4+n], nil
}

// Settings returns the decrypted settings payload of the session's file.
func (u *UnlockedSlot) Settings() ([]byte, error) {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	var out []byte
	err := withVault(u.settingsKey, func(key []byte) (err error) {
		out, err = openSettingsSection(key, u.Container.Settings)
		return err
	})
	return out, err
}

// SaveSettings replaces the file's settings section with payload and
// writes the container to path.
func (u *UnlockedSlot) SaveSettings(path string, payload []byte) error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return errSlotObliterated
	}
	var sec settingsSection
	err := withVault(u.settingsKey, func(key []byte) (err error) {
		sec, err = sealSettingsSection(key, payload)
		return err
	})
	if err != nil {
		return err
	}
	u.Container.Settings = sec
	return WriteSlotContainer(path, u.Container)
}

// SettingsAccessField is K_settings sealed under one slot's own K_i,
// AES-256-GCM(K_i, K_settings), stored inside that slot's encrypted
// content (Keystore.SettingsAccess).
type SettingsAccessField struct {
	Nonce   []byte `json:"nonce"`   // nonceLen bytes
	Wrapped []byte `json:"wrapped"` // keyLen+gcmTagLen bytes
}

// SealSettingsAccess seals settingsKey under ownKi.
func SealSettingsAccess(ownKi, settingsKey []byte) (SettingsAccessField, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return SettingsAccessField{}, errors.New(i18n.T("keystore.err_nonce", err))
	}
	wrapped, err := aesgcmEncrypt(ownKi, nonce, settingsKey)
	if err != nil {
		return SettingsAccessField{}, err
	}
	return SettingsAccessField{Nonce: nonce, Wrapped: wrapped}, nil
}

// OpenSettingsAccess recovers K_settings from f with ownKi.
func OpenSettingsAccess(ownKi []byte, f SettingsAccessField) ([]byte, error) {
	if len(f.Nonce) != nonceLen {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	plain, err := aesgcmDecrypt(ownKi, f.Nonce, f.Wrapped)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return plain, nil
}

// randomSettingsAccessField returns random bytes shaped like a real
// SettingsAccessField, for a noise slot's filler.
func randomSettingsAccessField() (SettingsAccessField, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return SettingsAccessField{}, errors.New(i18n.T("keystore.err_nonce", err))
	}
	wrapped := make([]byte, keyLen+gcmTagLen)
	if _, err := rand.Read(wrapped); err != nil {
		return SettingsAccessField{}, errors.New(i18n.T("keystore.err_slot_random", err))
	}
	return SettingsAccessField{Nonce: nonce, Wrapped: wrapped}, nil
}
