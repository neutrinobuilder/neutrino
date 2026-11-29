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
	"encoding/hex"
	"errors"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// A sibling that entered the network to confirm is confirmed by a valid
// member only with the confirmation code shown on its own screen: the
// member seals a random nonce to the sibling's file device key, only that
// device opens it and shows the code derived from it, and the user types
// the code on the member, which then endorses the sibling with its
// network key.

// ErrConfirmCode is returned for a confirmation code that does not match.
var ErrConfirmCode = errors.New("confirmation code rejected")

// StartConfirmation creates the challenge for sibling id, a member to
// confirm, and returns it sealed to the sibling's file device key, to
// send over the device channel. Refused while this device is not itself
// a valid member of the network. A new challenge replaces the previous
// one for the same sibling.
func (u *UnlockedSlot) StartConfirmation(id []byte) (string, error) {
	d, ok := u.Devices()
	if !ok {
		return "", errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	now := time.Now()
	g := d.network(now)
	if !g.Active(d.MemberID(), now.UTC().Unix()) {
		return "", errors.New(i18n.T("keystore.err_confirm_not_member"))
	}
	i, ok := d.siblingIndex(id)
	if !ok {
		return "", errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	target := d.Siblings[i]
	if st, _ := g.State(target.Device.ID(), now.UTC().Unix()); st != keymodel.ToConfirm {
		return "", errors.New(i18n.T("keystore.err_confirm_not_pending"))
	}
	c, sealed, err := keymodel.NewChallenge(target.Device, now.UTC().Unix())
	if err != nil {
		return "", err
	}
	u.challengesMu.Lock()
	if u.challenges == nil {
		u.challenges = map[string]*keymodel.Challenge{}
	}
	u.challenges[hex.EncodeToString(id)] = c
	u.challengesMu.Unlock()
	return sealed, nil
}

// ConfirmationCode opens a challenge sealed to this device and returns
// the code to show on its screen.
func (u *UnlockedSlot) ConfirmationCode(sealed string) (string, error) {
	d, ok := u.Devices()
	if !ok {
		return "", errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	k, err := d.fileDevice()
	if err != nil {
		return "", err
	}
	return keymodel.OpenChallenge(k, sealed)
}

// ConfirmSibling checks code against the challenge sent to sibling id
// and, if it matches, endorses the sibling with this device's network
// key opened with password and queues its data for every sibling. A
// wrong code counts against the challenge's attempts; an expired or
// exhausted challenge is dropped and a new one is needed.
func (u *UnlockedSlot) ConfirmSibling(path, password string, id []byte, code string) error {
	key := hex.EncodeToString(id)
	d, ok := u.Devices()
	if !ok {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if _, err := d.netSigner(password); err != nil {
		return err
	}
	c, err := u.checkChallenge(key, code)
	if err != nil {
		return err
	}
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		i, ok := d.siblingIndex(id)
		if !ok {
			return false, errors.New(i18n.T("keystore.err_sibling_unknown"))
		}
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		s := &d.Siblings[i]
		if s.Device.ID() != c.Device.ID() {
			return false, errors.New(i18n.T("keystore.err_sibling_unknown"))
		}
		cert := memberCert(*s)
		cert.EndorseMember(d.MemberID(), signer)
		s.Endorsements = cert.Endorsements
		d.queueEntry(s.DeviceID)
		return true, nil
	})
}

// checkChallenge checks code against the challenge held under key: the
// challenge is dropped once the code matches, or once it expired or ran
// out of attempts; a wrong code returns ErrConfirmCode and keeps it.
func (u *UnlockedSlot) checkChallenge(key, code string) (*keymodel.Challenge, error) {
	u.challengesMu.Lock()
	c := u.challenges[key]
	u.challengesMu.Unlock()
	if c == nil {
		return nil, errors.New(i18n.T("keystore.err_confirm_no_challenge"))
	}
	match, err := c.Check(code, time.Now().UTC().Unix())
	if err != nil {
		u.challengesMu.Lock()
		delete(u.challenges, key)
		u.challengesMu.Unlock()
		if errors.Is(err, keymodel.ErrChallengeExpired) {
			return nil, errors.New(i18n.T("keystore.err_confirm_expired"))
		}
		return nil, errors.New(i18n.T("keystore.err_confirm_exhausted"))
	}
	if !match {
		return nil, ErrConfirmCode
	}
	u.challengesMu.Lock()
	delete(u.challenges, key)
	u.challengesMu.Unlock()
	return c, nil
}

// requesterKey is the key of the challenge that proves a requester.
func requesterKey(id []byte) string { return "requester:" + hex.EncodeToString(id) }

// StartRequesterCheck creates the challenge for sibling id, an active
// member that asked something this device is about to confirm (a removal,
// a remote nuke, a detach), and returns it sealed to the sibling's file
// device key: its code shows on that sibling's screen, so typing it here
// proves the user asked from that sibling.
func (u *UnlockedSlot) StartRequesterCheck(id []byte) (string, error) {
	d, ok := u.Devices()
	if !ok {
		return "", errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	now := time.Now()
	g := d.network(now)
	i, ok := d.siblingIndex(id)
	if !ok {
		return "", errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	target := d.Siblings[i]
	if !g.Active(target.Device.ID(), now.UTC().Unix()) {
		return "", errors.New(i18n.T("keystore.err_requester_not_member"))
	}
	c, sealed, err := keymodel.NewChallenge(target.Device, now.UTC().Unix())
	if err != nil {
		return "", err
	}
	u.challengesMu.Lock()
	if u.challenges == nil {
		u.challenges = map[string]*keymodel.Challenge{}
	}
	u.challenges[requesterKey(id)] = c
	u.challengesMu.Unlock()
	return sealed, nil
}

// CheckRequesterCode checks code against the challenge sent to sibling
// id by StartRequesterCheck: nil once it matches.
func (u *UnlockedSlot) CheckRequesterCode(id []byte, code string) error {
	_, err := u.checkChallenge(requesterKey(id), code)
	return err
}
