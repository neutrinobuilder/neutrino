package security

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// StartRootSubstitution replaces the identity's root with the one of
// the new words' seed, certifying this device and the devices inUse
// (Keystore.StartRootSubstitution), as TUIParams.StartRootSubstitution
// in cmd/main.go, saves, and wakes the device channel, which brings the
// new root to the devices inUse. The announcement to the contacts rides
// in the probe cycle's knocks.
func StartRootSubstitution(st *appstate.State, seed []byte, inUse []keymodel.KeyID) error {
	if st.KS == nil {
		return errors.New(i18n.T("tui.add_contact_unavailable"))
	}
	if err := st.KS.StartRootSubstitution(seed, inUse); err != nil {
		return err
	}
	if err := st.SaveKS(); err != nil {
		return err
	}
	if st.Device != nil {
		st.Device.Wake()
	}
	return nil
}

// AdoptRootRotation applies a root received from another device hosting
// the identity in a rotation blob of the device channel, with its
// substitution (Keystore.AdoptRootRotation), and saves.
func AdoptRootRotation(st *appstate.State, r keystore.RootRotation) error {
	if st.KS == nil {
		return errors.New(i18n.T("tui.add_contact_unavailable"))
	}
	if err := st.KS.AdoptRootRotation(r); err != nil {
		return err
	}
	return st.SaveKS()
}

// ApplyContactRoot reports a substitution of a contact's root the
// keystore applied or keeps waiting and, once applied, moves the member
// to the new identity key in the rooms hosted here and confirms it to
// the contact, as applyContactRoot in tui.go.
func ApplyContactRoot(st *appstate.State, c keystore.ContactRootChange) {
	if c.Pending {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.root_sub_pending"), c.Username, c.Username))
		return
	}
	if len(c.OldPub) > 0 && !c.Again {
		if st.Registry != nil {
			st.Registry.RenameMember(c.OldPub, c.NewPub)
		}
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.root_sub_applied"), c.Username))
		st.FireContactsTick()
	}
	_ = st.SaveKS()
	if st.Transport == nil {
		return
	}
	pub := ed25519.PublicKey(append([]byte(nil), c.NewPub...))
	for _, addr := range st.KS.ContactAddresses(c.NewPub) {
		go sendRootRotateAck(st.KS.SealKnockTo, st.Transport.DialContext, addr, pub, nil, st.KS.Username, st.KS.IdentityPubKey(), nil)
	}
}

// mergeSyncedContacts merges an indoor.SyncPayload received via
// device_sync/device_sync_ack (devicenet.MergeSyncData: contacts,
// devices, sibling entries), wakes the device channel when siblings
// joined, and returns the tombstone rows of the contacts this identity
// deleted, nil if none.
func mergeSyncedContacts(st *appstate.State, data []byte) ([]byte, error) {
	rows, joined, err := devicenet.MergeSyncData(st.Session, st.KsPath, st.Config, data, func(j keystore.SiblingJoin) {
		st.AppendConsoleEvent(devicenet.SiblingJoinedLine(j))
	}, func(id []byte) {
		if st.Device != nil {
			st.Device.SiblingBack(id)
		}
	})
	if joined && st.Device != nil {
		st.Device.Wake()
	}
	st.FireContactsTick()
	return rows, err
}
