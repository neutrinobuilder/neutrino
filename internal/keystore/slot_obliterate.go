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
	"errors"

	"neutrino/internal/i18n"
)

// ObliterateOtherSlots overwrites every slot in c except keepIdx with
// fresh random bytes, field by field, each exactly as long as the
// field it replaces, the container's slot count and every slot's byte
// size stay identical, so the file looks structurally unchanged to
// anyone without a password. No slot's own password or K_i is ever
// needed for this: destroying a ciphertext requires no more than
// overwriting its bytes, never decrypting it first. The caller does not
// know, and does not need to know, which indices held a real identity
// versus pre-existing noise, every one of them is overwritten alike.
func ObliterateOtherSlots(c *slotContainer, keepIdx int) error {
	for i := range c.Slots {
		if i == keepIdx {
			continue
		}
		if err := randomizeSlot(&c.Slots[i]); err != nil {
			return err
		}
	}
	return nil
}

func randomizeSlot(s *slotEntry) error {
	fields := []*[]byte{&s.Salt, &s.WrapNonce, &s.WrappedKi, &s.ContentNonce, &s.Content}
	for _, f := range fields {
		fresh := make([]byte, len(*f))
		if _, err := rand.Read(fresh); err != nil {
			return errors.New(i18n.T("keystore.err_slot_random", err))
		}
		*f = fresh
	}
	return nil
}

// slotObliteratedError is returned by every save through a session
// whose own slot has been obliterated (DeleteOwnSlot,
// ObliterateAllButDuressAndWrite, ObliterateAllAndWrite).
type slotObliteratedError struct{}

func (slotObliteratedError) Error() string { return i18n.T("keystore.err_slot_obliterated") }

var errSlotObliterated error = slotObliteratedError{}

// ObliterateOtherSlotsAndWrite is ObliterateOtherSlots on every slot but
// u's own, followed by writing the container to path, both under the
// container's lock so no concurrent save writes an older copy over it.
func (u *UnlockedSlot) ObliterateOtherSlotsAndWrite(path string) error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if err := ObliterateOtherSlots(u.Container, u.Idx); err != nil {
		return err
	}
	if err := WriteSlotContainer(path, u.Container); err != nil {
		return err
	}
	u.othersObliterated = true
	return nil
}

// ObliterateAllAndWrite overwrites every slot of the file, u's own and
// the decoy's included, and writes the container to path, under the
// container's lock: no password opens anything in the file any more.
// From then on every save through u is refused (errSlotObliterated), so
// no save still in flight writes the file again once it is deleted.
func (u *UnlockedSlot) ObliterateAllAndWrite(path string) error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if err := ObliterateOtherSlots(u.Container, -1); err != nil {
		return err
	}
	u.obliterated = true
	return WriteSlotContainer(path, u.Container)
}

// ObliterateAllButDuressAndWrite is ObliterateOtherSlots keeping only
// the decoy slot reachable from u's DuressAccess, followed by
// writing the container to path, under the container's lock: u's own
// slot, every other real identity's slot and every noise slot are
// overwritten. From then on every save through u is refused
// (errSlotObliterated), so no save still in flight can reseal its slot.
func (u *UnlockedSlot) ObliterateAllButDuressAndWrite(path string) error {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	duressKi, err := OpenDuressAccess(u.Ki, u.Identity.DuressAccess)
	if err != nil {
		return err
	}
	duressIdx, ok := FindSlotByKi(u.Container, duressKi)
	if !ok {
		return errors.New(i18n.T("keystore.err_duress_slot_not_found"))
	}
	if err := ObliterateOtherSlots(u.Container, duressIdx); err != nil {
		return err
	}
	u.obliterated = true
	return WriteSlotContainer(path, u.Container)
}
