// Package security holds the Android app security operations: contacts,
// passwords and duress, interface lock, knocks and probes, member danger
// alerts, removals, root rotation, rescue pod and nuke.
package security

import (
	"bytes"
	"errors"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/internal/keystore"
)

// AddContacts adds or merges incoming into the session's identity and
// writes the file. On a real identity every new contact gets a
// fabricated counterpart in the decoy identity (AddMirroredContacts,
// decoy names from st.Config) and both slots are written together; the
// decoy identity itself adds plainly. rejected lists the
// IdentityPubs skipped because this identity deleted them.
func AddContacts(st *appstate.State, incoming []keystore.Contact) (added, updated int, rejected [][]byte, err error) {
	u := st.Session
	if u.Identity.IsDuress {
		added, updated, rejected, err = u.AddPlainContacts(incoming)
		if err != nil {
			return 0, 0, nil, err
		}
		return added, updated, rejected, st.SaveKS()
	}
	cfg := st.Config
	added, updated, rejected, duressIdx, duressKi, duressPlain, err := u.AddMirroredContacts(incoming, func(existingFirstNames map[string]bool) keystore.Contact {
		return keystore.NewDecoyContact(cfg.Lang, cfg.DecoySecondaryLangs, cfg.DecoySecondaryLangPct, cfg.DecoyIntlPct, cfg.DecoyInitialPct, existingFirstNames)
	})
	if err != nil {
		return 0, 0, nil, err
	}
	if added > 0 {
		return added, updated, rejected, u.SaveWithDuress(st.KsPath, duressIdx, duressKi, duressPlain)
	}
	return added, updated, rejected, st.SaveKS()
}

// AddContact is AddContacts for a single contact added by the user,
// which lifts a previous deletion of it.
func AddContact(st *appstate.State, c keystore.Contact) error {
	st.Session.Identity.MarkManualReadd(&c)
	_, _, _, err := AddContacts(st, []keystore.Contact{c})
	return err
}

// DeleteContact deletes the contact with IdentityPub pub: records its
// tombstone, empties its entry in place and, on a real identity, its
// decoy counterpart too, then writes the file. An unknown pub is a
// no-op.
func DeleteContact(st *appstate.State, pub []byte) error {
	u := st.Session
	idx := -1
	for i, c := range u.Identity.ContactsSnapshot() {
		if bytes.Equal(c.IdentityPub, pub) {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil
	}
	u.Identity.RecordContactDeletion(pub)
	if u.Identity.IsDuress {
		if err := u.EmptyPlainContact(idx); err != nil {
			return err
		}
		return st.SaveKS()
	}
	duressIdx, duressKi, duressPlain, hadMirror, err := u.EmptyMirroredContact(idx)
	if err != nil {
		return err
	}
	if !hadMirror {
		return st.SaveKS()
	}
	return u.SaveWithDuress(st.KsPath, duressIdx, duressKi, duressPlain)
}

// ContactFromCard returns the contact named by the encoded card, whose
// identity key must be pub (the one the user was shown).
func ContactFromCard(username, localName string, pub []byte, card string) (keystore.Contact, error) {
	decoded, err := keymodel.DecodeCard(card)
	if err != nil {
		return keystore.Contact{}, errors.New(i18n.T("tui.err_qr_invalid_format"))
	}
	c, err := keystore.ContactFromCard(username, localName, decoded, time.Now())
	if err != nil || !bytes.Equal(c.IdentityPub, pub) {
		return keystore.Contact{}, errors.New(i18n.T("tui.err_qr_invalid_format"))
	}
	return c, nil
}
