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
	"neutrino/internal/keymodel"
	"sync"
	"time"

	"neutrino/internal/i18n"
)

// UnlockedSlot bundles everything a session needs to later reseal
// exactly the slots it has touched, leaving every other slot, other
// real identities never unlocked this session, every noise placeholder
// untouched byte for byte. Container is the whole file as read from
// disk: SaveSlot/SaveWithDuress write it back in full, but only after
// mutating this one identity's own slot (and, when applicable,
// duress's).
type UnlockedSlot struct {
	Container *slotContainer
	Idx       int
	// ki is K_i, the key of this session's own slot, kept encrypted in
	// the RAM vault: whoever holds it opens the slot, root seed
	// included. Each use opens it for an instant (withKi).
	ki       vaultBytes
	Identity *Keystore
	// passwordFile/passwordIdentity are retained, encrypted in the RAM
	// vault, for the lifetime of the session because later operations
	// (AddRealIdentity, ChangePasswordIdentity, VerifyPasswordIdentity)
	// need to wrap a slot's K_i again; each opens them for an instant
	// (withPasswords).
	passwordFile     vaultBytes
	passwordIdentity vaultBytes
	// settingsKey is K_settings, opened from Identity.SettingsAccess at
	// unlock time, the key of the file-level settings section
	// (settings_section.go), kept encrypted in the RAM vault and opened
	// for an instant at each use (withVault).
	settingsKey vaultBytes
	// devicesKey is K_devices, opened from Identity.DevicesAccess at
	// unlock time, the key of the file-level devices section
	// (devices_section.go), kept like settingsKey. Empty for a duress
	// session.
	devicesKey vaultBytes
	// obliterated is set, under Container.mu, once this session's own
	// slot has been overwritten: every later save through this session
	// is refused, so a save still in flight never reseals the slot.
	obliterated bool
	// othersObliterated is set once every slot but this session's own
	// has been overwritten (ObliterateOtherSlotsAndWrite, or the source
	// session of PromoteDuress obliterated): from the duress identity,
	// AddRealIdentity then knows every other slot is noise.
	othersObliterated bool

	// onSaved, set with SetOnSaved, runs after every successful write of
	// this identity's slot, outside the slot locks.
	onSavedMu sync.Mutex
	onSaved   func()

	// challenges holds, by hex DeviceID, the confirmation challenge this
	// device sent to each sibling to confirm, in RAM only: one request,
	// valid ten minutes (sibling_confirm.go).
	challengesMu sync.Mutex
	challenges   map[string]*keymodel.Challenge
	// cardsTried holds the IDs of the blobs this session already tried
	// as sibling cards of the open identity, in RAM only.
	cardsMu    sync.Mutex
	cardsTried map[string]bool
	// hostChecked holds, by hex DeviceID, the file device key of the
	// member whose code this device checked to enter its network
	// (CheckHostCode), the only one JoinNetwork takes entries from.
	hostChecked map[string]keymodel.KeyID
}

// SetOnSaved sets f to run after every successful write of this
// identity's slot (SaveSlot, SaveWithDuress), outside the slot locks;
// nil removes it.
func (u *UnlockedSlot) SetOnSaved(f func()) {
	u.onSavedMu.Lock()
	u.onSaved = f
	u.onSavedMu.Unlock()
}

// savedHook returns the function to run after a write of the slot: the
// one set with SetOnSaved when err is nil, a no-op otherwise.
func (u *UnlockedSlot) savedHook(err *error) func() {
	return func() {
		if *err != nil {
			return
		}
		u.onSavedMu.Lock()
		f := u.onSaved
		u.onSavedMu.Unlock()
		if f != nil {
			f()
		}
	}
}

// LoadAndUnlock reads path's whole container and unlocks one slot from
// it in a single call. ok is false (err nil) when no slot answered to
// this password combination, the same non-distinguishable outcome as
// UnlockSlot.
func LoadAndUnlock(path, passwordFile, passwordIdentity string) (*UnlockedSlot, bool, error) {
	c, err := ReadSlotContainer(path)
	if err != nil {
		return nil, false, err
	}
	idx, ki, ks, ok, err := UnlockSlot(c, passwordFile, passwordIdentity)
	if err != nil || !ok {
		return nil, ok, err
	}
	settingsKey, err := OpenSettingsAccess(ki, ks.SettingsAccess)
	if err != nil {
		return nil, false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	var devicesKey []byte
	if !ks.IsDuress {
		if devicesKey, err = OpenSettingsAccess(ki, ks.DevicesAccess); err != nil {
			return nil, false, errors.New(i18n.T("keystore.err_format_unrecognized"))
		}
		d, _, err := openDevicesSection(devicesKey, c.Devices)
		if err != nil {
			return nil, false, err
		}
		applyDeviceSection(ks, d)
	}
	if _, err := ks.EnsureModel(time.Now()); err != nil {
		return nil, false, err
	}
	return &UnlockedSlot{Container: c, Idx: idx, ki: newVaultBytes(ki), Identity: ks, passwordFile: vaultString(passwordFile), passwordIdentity: vaultString(passwordIdentity), settingsKey: newVaultBytes(settingsKey), devicesKey: newVaultBytes(devicesKey)}, true, nil
}

// errNoSlotKey is returned when this session's K_i cannot be opened
// from the vault.
var errNoSlotKey = errors.New("keystore: slot key unavailable")

// withKi opens K_i from the vault for the duration of fn, then zeroes
// the plaintext. fn must not keep ki or any slice of it.
func (u *UnlockedSlot) withKi(fn func(ki []byte) error) error {
	return withVault(u.ki, fn)
}

// withVault opens the key held by v for the duration of fn, then
// zeroes the plaintext; errNoSlotKey if v is empty. fn must not keep
// the key or any slice of it.
func withVault(v vaultBytes, fn func(key []byte) error) error {
	var err error
	v.open(func(key []byte) {
		if key == nil {
			err = errNoSlotKey
			return
		}
		err = fn(key)
	})
	return err
}

// hasDevicesKey reports whether this session holds K_devices (false
// for a duress session).
func (u *UnlockedSlot) hasDevicesKey() bool { return u.devicesKey.isSet() }

// openDevices opens the file-level devices section with K_devices.
func (u *UnlockedSlot) openDevices() (d DeviceSection, size int, err error) {
	err = withVault(u.devicesKey, func(key []byte) (err error) {
		d, size, err = openDevicesSection(key, u.Container.Devices)
		return err
	})
	return d, size, err
}

// sealDevices seals d as the file-level devices section with K_devices.
func (u *UnlockedSlot) sealDevices(d DeviceSection, prevSize int) (sec settingsSection, size int, err error) {
	err = withVault(u.devicesKey, func(key []byte) (err error) {
		sec, size, err = sealDevicesSection(key, d, prevSize)
		return err
	})
	return sec, size, err
}

// openDuressAccess opens K_i_duress from u.Identity.DuressAccess with
// this session's K_i.
func (u *UnlockedSlot) openDuressAccess() (duressKi []byte, err error) {
	err = u.withKi(func(ki []byte) (err error) {
		duressKi, err = OpenDuressAccess(ki, u.Identity.DuressAccess)
		return err
	})
	return duressKi, err
}

// SaveSlot reseals u.Identity's current content into its own slot and
// writes the whole container back to path. Every other slot, duress's
// included, passes through unchanged: this call never needs, and
// never has, their password or K_i. Runs entirely under the identity's
// mu, so concurrent saves never interleave and the file always ends up
// holding the latest one.
func (u *UnlockedSlot) SaveSlot(path string) (err error) {
	defer u.savedHook(&err)()
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return errSlotObliterated
	}
	u.Identity.mu.Lock()
	defer u.Identity.mu.Unlock()
	u.Identity.noteEnteredLocked(time.Now())
	plain, err := u.slotPlainLocked()
	if err != nil {
		return err
	}
	if err := u.withKi(func(ki []byte) error { return sealSlotContent(&u.Container.Slots[u.Idx], ki, plain) }); err != nil {
		return err
	}
	return WriteSlotContainer(path, u.Container)
}

// SaveWithDuress is SaveSlot plus resealing duress's own slot content
// with duressPlain, under K_i_duress (opened from DuressAccess, no
// password needed, zeroed after use), used whenever this session's
// operation also wrote into duress's mirrored content.
func (u *UnlockedSlot) SaveWithDuress(path string, duressIdx int, duressPlain []byte) (err error) {
	defer u.savedHook(&err)()
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return errSlotObliterated
	}
	u.Identity.mu.Lock()
	defer u.Identity.mu.Unlock()
	u.Identity.noteEnteredLocked(time.Now())
	plain, err := u.slotPlainLocked()
	if err != nil {
		return err
	}
	if err := u.withKi(func(ki []byte) error { return sealSlotContent(&u.Container.Slots[u.Idx], ki, plain) }); err != nil {
		return err
	}
	if err := u.sealDuressLocked(duressIdx, duressPlain); err != nil {
		return err
	}
	return WriteSlotContainer(path, u.Container)
}

// slotPlainLocked serializes u.Identity's slot content, without the
// file-level fields for a real identity (realSlotPlain). The caller
// holds u.Identity.mu.
func (u *UnlockedSlot) slotPlainLocked() ([]byte, error) {
	if u.Identity.IsDuress {
		plain, err := json.Marshal(u.Identity)
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_marshal", err))
		}
		return plain, nil
	}
	return realSlotPlain(u.Identity)
}
