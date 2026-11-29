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
	"time"
)

// deletedContactIdx returns the index of the DeletedContacts row for
// identityPub, or -1 if none exists yet.
func (ks *Keystore) deletedContactIdx(identityPub []byte) int {
	for i, d := range ks.DeletedContacts {
		if bytes.Equal(d.IdentityPub, identityPub) {
			return i
		}
	}
	return -1
}

// active reports whether the tombstone applies: deleted after the
// latest manual re-add.
func (d DeletedContact) active() bool {
	return d.DeletedAt.After(d.ReaddedAt)
}

// HasDeletedContact reports whether identityPub has a tombstone that
// still applies, checked before accepting an incoming live contact
// during sync, so a stale copy from a sibling that hasn't learned of the
// deletion yet is never re-merged.
func (ks *Keystore) HasDeletedContact(identityPub []byte) bool {
	i := ks.deletedContactIdx(identityPub)
	return i != -1 && ks.DeletedContacts[i].active()
}

// MarkManualReadd prepares c, about to be added by hand, to lift its
// tombstone: if one applies, c.ReaddedAt is set to now, later than the
// deletion. A manual add is a decision taken after the deletion, a sync
// copy is not.
func (ks *Keystore) MarkManualReadd(c *Contact) {
	ks.mu.Lock()
	deleted := ks.HasDeletedContact(c.IdentityPub)
	ks.mu.Unlock()
	if deleted {
		c.ReaddedAt = time.Now()
	}
}

// admitContactLocked decides whether the incoming live contact inc may
// enter the address book: always with no tombstone that applies; with
// one, only if inc was re-added after that deletion (inc.ReaddedAt
// later than DeletedAt), and then the row records the re-add and stops
// applying. Called with ks.mu held.
func (ks *Keystore) admitContactLocked(inc Contact) bool {
	i := ks.deletedContactIdx(inc.IdentityPub)
	if i == -1 {
		return true
	}
	row := &ks.DeletedContacts[i]
	if inc.ReaddedAt.After(row.ReaddedAt) {
		row.ReaddedAt = inc.ReaddedAt
	}
	return !row.active()
}

// RecordContactDeletion creates identityPub's tombstone row, or makes
// an existing row apply again after a re-add (new DeletedAt, its sibling
// confirmations start over); a no-op while the row already applies.
// Called from the real deletion path (EmptyMirroredContact's caller),
// never for duress's own mirrored contacts.
func (ks *Keystore) RecordContactDeletion(identityPub []byte) {
	if i := ks.deletedContactIdx(identityPub); i != -1 {
		row := &ks.DeletedContacts[i]
		if !row.active() {
			row.DeletedAt = time.Now()
			if !row.DeletedAt.After(row.ReaddedAt) {
				row.DeletedAt = row.ReaddedAt.Add(time.Nanosecond)
			}
			row.ConfirmedSiblings = nil
		}
		return
	}
	ks.DeletedContacts = append(ks.DeletedContacts, DeletedContact{
		IdentityPub: append([]byte(nil), identityPub...),
		DeletedAt:   time.Now(),
	})
}

// DeletedContactRow returns a copy of identityPub's tombstone row,
// ready to send to a sibling that just sent a stale live copy of that
// same contact, ok is false if no such row exists.
func (ks *Keystore) DeletedContactRow(identityPub []byte) (row DeletedContact, ok bool) {
	i := ks.deletedContactIdx(identityPub)
	if i == -1 {
		return DeletedContact{}, false
	}
	row = ks.DeletedContacts[i]
	row.ConfirmedSiblings = append([][]byte(nil), row.ConfirmedSiblings...)
	return row, true
}

// DeletedContactsSnapshot returns a copy of the tombstone rows as sent
// to a sibling inside an identity update or a device_sync: identity,
// deletion and re-add times only. ConfirmedSiblings stays local, so an
// acknowledgement never changes the state sent to the siblings.
func (ks *Keystore) DeletedContactsSnapshot() []DeletedContact {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	out := make([]DeletedContact, 0, len(ks.DeletedContacts))
	for _, d := range ks.DeletedContacts {
		out = append(out, DeletedContact{
			IdentityPub: append([]byte(nil), d.IdentityPub...),
			DeletedAt:   d.DeletedAt,
			ReaddedAt:   d.ReaddedAt,
		})
	}
	return out
}

// AdoptDeletedContact merges an incoming tombstone row (received from a
// sibling) into ks.DeletedContacts: creates the row if this identity
// never had it, otherwise keeps the latest deletion and the latest
// re-add of the two (a newer deletion brings its own sibling
// confirmations, an equal one unions them). Returns whether the row
// applies after the merge: the caller then deletes any live contact
// matching incoming.IdentityPub.
func (ks *Keystore) AdoptDeletedContact(incoming DeletedContact) (applies bool) {
	i := ks.deletedContactIdx(incoming.IdentityPub)
	if i == -1 {
		ks.DeletedContacts = append(ks.DeletedContacts, DeletedContact{
			IdentityPub:       append([]byte(nil), incoming.IdentityPub...),
			DeletedAt:         incoming.DeletedAt,
			ReaddedAt:         incoming.ReaddedAt,
			ConfirmedSiblings: append([][]byte(nil), incoming.ConfirmedSiblings...),
		})
		return incoming.active()
	}
	row := &ks.DeletedContacts[i]
	switch {
	case incoming.DeletedAt.After(row.DeletedAt):
		row.DeletedAt = incoming.DeletedAt
		row.ConfirmedSiblings = append([][]byte(nil), incoming.ConfirmedSiblings...)
	case incoming.DeletedAt.Equal(row.DeletedAt):
		for _, dev := range incoming.ConfirmedSiblings {
			ks.addConfirmedSibling(i, dev)
		}
	}
	if incoming.ReaddedAt.After(row.ReaddedAt) {
		row.ReaddedAt = incoming.ReaddedAt
	}
	return row.active()
}

// ConfirmSiblingForDeletion adds deviceID to identityPub's tombstone row
// called once that sibling has acked having adopted the tombstone. A
// no-op if the row doesn't exist (shouldn't happen in correct usage:
// the row is always created before anyone could be asked to confirm
// it) or if deviceID is already recorded.
func (ks *Keystore) ConfirmSiblingForDeletion(identityPub, deviceID []byte) {
	i := ks.deletedContactIdx(identityPub)
	if i == -1 {
		return
	}
	ks.addConfirmedSibling(i, deviceID)
}

func (ks *Keystore) addConfirmedSibling(rowIdx int, deviceID []byte) {
	for _, existing := range ks.DeletedContacts[rowIdx].ConfirmedSiblings {
		if bytes.Equal(existing, deviceID) {
			return
		}
	}
	ks.DeletedContacts[rowIdx].ConfirmedSiblings = append(ks.DeletedContacts[rowIdx].ConfirmedSiblings, append([]byte(nil), deviceID...))
}
