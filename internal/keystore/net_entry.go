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
	"encoding/hex"
	"errors"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// Entry of a device E into another network R. E shows its network card
// (its own sibling entry); a valid member A of R takes it and seals a
// challenge to E's file device key, E seals one to A's: each user types
// on one device the code the other shows. A admits E into R once E's
// code matches; E takes R's entries only from the A whose code matched,
// so a card in the wrong hands never brings E into another network.

// ErrNetEntrySiblings: a device with siblings cannot enter another
// network.
var ErrNetEntrySiblings = errors.New("keystore: device has siblings")

// NetworkCardEntry returns this device's own sibling entry, the content
// of its network card; ErrNetEntrySiblings when it has siblings.
func (u *UnlockedSlot) NetworkCardEntry() (SiblingEntry, error) {
	d, ok := u.Devices()
	if !ok {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if len(d.Siblings) > 0 {
		return SiblingEntry{}, ErrNetEntrySiblings
	}
	return u.NetworkCardEntryAny()
}

// NetworkCardEntryAny returns this device's own sibling entry, siblings
// or not: what a member admitting a device sends it first.
func (u *UnlockedSlot) NetworkCardEntryAny() (SiblingEntry, error) {
	entries, _, err := u.SiblingSyncEntries()
	if err != nil {
		return SiblingEntry{}, err
	}
	if len(entries) == 0 {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	own := entries[0]
	own.Pos = 0
	return own, nil
}

// CheckNetworkCard checks e, a network card, and returns an error when it
// is malformed, this device's own, or of a device already in the network.
func (u *UnlockedSlot) CheckNetworkCard(e SiblingEntry) error {
	d, ok := u.Devices()
	if !ok {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if len(e.DeviceID) == 0 || !e.Device.Valid() || !e.NetKey.Valid() || !validDuress(e) {
		return errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	if bytes.Equal(e.DeviceID, d.DeviceID) {
		return errors.New(i18n.T("keystore.err_net_card_own"))
	}
	if _, ok := d.siblingIndex(e.DeviceID); ok {
		return errors.New(i18n.T("keystore.err_net_card_known"))
	}
	if d.leftItself(e.DeviceID) {
		return errors.New(i18n.T("keystore.err_net_card_left"))
	}
	if d.isDetached(e.DeviceID) {
		return errors.New(i18n.T("keystore.err_net_card_detached"))
	}
	return nil
}

// StartNetworkEntry returns the challenge sealed to the file device key
// of e, the network card of a device entering this network, whose code
// it shows. Refused when this device is not valid in its network.
func (u *UnlockedSlot) StartNetworkEntry(e SiblingEntry) (string, error) {
	if err := u.CheckNetworkCard(e); err != nil {
		return "", err
	}
	if !u.NetworkSelfValid() {
		return "", errors.New(i18n.T("keystore.err_confirm_not_member"))
	}
	c, sealed, err := keymodel.NewChallenge(e.Device, time.Now().UTC().Unix())
	if err != nil {
		return "", err
	}
	u.keepChallenge(entrantKey(e.DeviceID), c)
	return sealed, nil
}

// CheckNetworkEntryCode checks code against the challenge sent to the
// entering device e. A wrong code returns ErrConfirmCode and keeps the
// challenge; an expired or exhausted one is dropped.
func (u *UnlockedSlot) CheckNetworkEntryCode(e SiblingEntry, code string) error {
	c, err := u.checkChallenge(entrantKey(e.DeviceID), code)
	if err != nil {
		return err
	}
	if c.Device.ID() != e.Device.ID() {
		return errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	return nil
}

// AdmitNetworkEntry takes e, the card of a device whose code matched
// (CheckNetworkEntryCode), into the sibling list and endorses it with
// this device's network key opened with password, as ConfirmSibling.
func (u *UnlockedSlot) AdmitNetworkEntry(path, password string, e SiblingEntry) error {
	d, ok := u.Devices()
	if !ok {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if _, err := d.netSigner(password); err != nil {
		return err
	}
	if err := u.CheckNetworkCard(e); err != nil {
		return err
	}
	e.Endorsements, e.LastSeen, e.LastSeenSig, e.Pos, e.Silent = nil, time.Time{}, keymodel.HybridSig{}, 0, false
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		d.mergeSiblingEntries([]SiblingEntry{e}, true, nil)
		if _, ok := d.siblingIndex(e.DeviceID); !ok {
			return false, errors.New(i18n.T("keystore.err_net_card_invalid"))
		}
		return true, d.endorseByCode(password, e.DeviceID, e.Device.ID())
	})
	if err != nil {
		return err
	}
	_, err = u.EndorseCodeConfirmed(path)
	return err
}

// endorseByCode endorses sibling id, whose file device key is dev, with
// this device's network key opened with password, queues its data for
// every sibling and the network's state for it, and records it as
// confirmed with its code.
func (d *DeviceSection) endorseByCode(password string, id []byte, dev keymodel.KeyID) error {
	i, ok := d.siblingIndex(id)
	if !ok {
		return errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	signer, err := d.netSigner(password)
	if err != nil {
		return err
	}
	s := &d.Siblings[i]
	if s.Device.ID() != dev {
		return errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	cert := memberCert(*s)
	cert.EndorseMember(d.MemberID(), signer)
	s.Endorsements = cert.Endorsements
	d.queueEntry(s.DeviceID)
	d.queueAllTo(s.DeviceID)
	d.queueNetStateTo(s.DeviceID)
	if !hasID(d.CodeConfirmed, id) {
		d.CodeConfirmed = append(d.CodeConfirmed, append([]byte(nil), id...))
	}
	return nil
}

// StartHostCheck returns, on the entering device, the challenge sealed to
// the file device key of host, the entry the member admitting this
// device sent over a session it proved with the same key, whose code
// that member shows. Refused when this device has siblings.
func (u *UnlockedSlot) StartHostCheck(host SiblingEntry) (string, error) {
	d, ok := u.Devices()
	if !ok {
		return "", errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if len(d.Siblings) > 0 {
		return "", ErrNetEntrySiblings
	}
	if len(host.DeviceID) == 0 || !host.Device.Valid() {
		return "", errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	c, sealed, err := keymodel.NewChallenge(host.Device, time.Now().UTC().Unix())
	if err != nil {
		return "", err
	}
	u.keepChallenge(hostKey(host.DeviceID), c)
	return sealed, nil
}

// CheckHostCode checks code against the challenge sent to host
// (StartHostCheck); errors as CheckNetworkEntryCode.
func (u *UnlockedSlot) CheckHostCode(host SiblingEntry, code string) error {
	c, err := u.checkChallenge(hostKey(host.DeviceID), code)
	if err != nil {
		return err
	}
	if c.Device.ID() != host.Device.ID() {
		return errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	u.challengesMu.Lock()
	if u.hostChecked == nil {
		u.hostChecked = map[string]keymodel.KeyID{}
	}
	u.hostChecked[hex.EncodeToString(host.DeviceID)] = host.Device.ID()
	u.challengesMu.Unlock()
	return nil
}

// JoinNetwork makes this device, with no siblings, a member of the
// network of host, whose code it checked (CheckHostCode): entries are
// host's SiblingSyncEntries, host first, and must carry this device's
// own entry endorsed by host. This device takes the network's order,
// itself last, and its members.
func (u *UnlockedSlot) JoinNetwork(path string, host SiblingEntry, entries []SiblingEntry) error {
	d, ok := u.Devices()
	if !ok {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if len(d.Siblings) > 0 {
		return ErrNetEntrySiblings
	}
	u.challengesMu.Lock()
	checked, ok := u.hostChecked[hex.EncodeToString(host.DeviceID)]
	u.challengesMu.Unlock()
	if !ok || checked != host.Device.ID() {
		return errors.New(i18n.T("keystore.err_net_entry_unchecked"))
	}
	dev, ok := d.DevicePub()
	if !ok || len(entries) < 2 || !bytes.Equal(entries[0].DeviceID, host.DeviceID) || entries[0].Device.ID() != host.Device.ID() {
		return errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	endorsed := false
	for _, e := range entries[1:] {
		if !bytes.Equal(e.DeviceID, d.DeviceID) || e.Device.ID() != dev.ID() {
			continue
		}
		cert := memberCert(e)
		for _, en := range cert.Endorsements {
			if en.Signer == host.Device.ID() && en.Invite == nil && entries[0].NetKey.Verify(keymodel.MemberMsg(cert.Member, cert.NetKey, cert.Issued), en.Sig) {
				endorsed = true
			}
		}
	}
	if !endorsed {
		return errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	u.challengesMu.Lock()
	delete(u.hostChecked, hex.EncodeToString(host.DeviceID))
	u.challengesMu.Unlock()
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		d.NetOrder = [][]byte{append([]byte(nil), d.DeviceID...)}
		d.adoptOrder(entries, true)
		d.mergeSiblingEntries(entries, true, entries[0].DeviceID)
		return true, nil
	})
}

// entrantKey and hostKey are the keys of the challenges of an entry into
// a network: to the entering device, held by the member admitting it,
// and to that member, held by the entering device.
func entrantKey(id []byte) string { return "entrant:" + hex.EncodeToString(id) }
func hostKey(id []byte) string    { return "host:" + hex.EncodeToString(id) }
