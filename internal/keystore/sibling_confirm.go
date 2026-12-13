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
	return u.startChallenge(id, u.identityPending(id))
}

// ConfirmableByCode returns the siblings /dev-confirm offers, by
// DeviceID: those to confirm in the network, and those valid in it but
// still to confirm in the open identity and not confirmed with their
// code by this device yet (a device born from a backup enters the
// network with the invitation alone, never the identity).
func (u *UnlockedSlot) ConfirmableByCode() map[string]bool {
	out := map[string]bool{}
	for id, st := range u.SiblingStates() {
		if st == SiblingToConfirm || u.identityPending([]byte(id)) {
			out[id] = true
		}
	}
	return out
}

// identityPending reports whether sibling id is to confirm in the open
// identity and this device has not confirmed it with its code yet.
func (u *UnlockedSlot) identityPending(id []byte) bool {
	if u.Identity.IsDuress {
		return false
	}
	d, ok := u.Devices()
	if !ok || hasID(d.CodeConfirmed, id) {
		return false
	}
	st, ok := u.Identity.SiblingIdentityState(id)
	return ok && st == keymodel.ToConfirm
}

// startChallenge is StartConfirmation; validToo also accepts a sibling
// already valid in the network, to confirm in the identity (indoor
// sync).
func (u *UnlockedSlot) startChallenge(id []byte, validToo bool) (string, error) {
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
	if st, _ := g.State(target.Device.ID(), now.UTC().Unix()); st != keymodel.ToConfirm && !(validToo && (st == keymodel.Valid || st == keymodel.Contested)) {
		return "", errors.New(i18n.T("keystore.err_confirm_not_pending"))
	}
	c, sealed, err := keymodel.NewChallenge(target.Device, now.UTC().Unix())
	if err != nil {
		return "", err
	}
	u.keepChallenge(hex.EncodeToString(id), c)
	return sealed, nil
}

// keepChallenge holds c under key, replacing the previous one.
func (u *UnlockedSlot) keepChallenge(key string, c *keymodel.Challenge) {
	u.challengesMu.Lock()
	defer u.challengesMu.Unlock()
	if u.challenges == nil {
		u.challenges = map[string]*keymodel.Challenge{}
	}
	u.challenges[key] = c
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
// key opened with password, queues its data for every sibling and the
// network's state for it, and endorses its device in the open identity
// (EndorseCodeConfirmed). A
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
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		return true, d.endorseByCode(password, id, c.Device.ID())
	})
	if err != nil {
		return err
	}
	_, err = u.EndorseCodeConfirmed(path)
	return err
}

// EndorseCodeConfirmed signs, in the open identity, the confirmation of
// the device of every sibling this device confirmed with its code whose
// card the identity holds and that is still to confirm, and saves the
// slot when anything changed: an identity closed at the time of the
// code, or whose card of that sibling arrived later, gets it now. An
// empty path leaves the saving to the caller.
func (u *UnlockedSlot) EndorseCodeConfirmed(path string) (bool, error) {
	if u.Identity.IsDuress {
		return false, nil
	}
	d, ok := u.Devices()
	if !ok {
		return false, nil
	}
	bc := u.BindingCheck()
	changed := false
	for _, id := range d.CodeConfirmed {
		if u.Identity.EndorseSiblingDevice(id, bc) {
			changed = true
		}
	}
	if !changed || path == "" {
		return changed, nil
	}
	return true, u.SaveSlot(path)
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

// ConfirmHints returns, by DeviceID, the siblings /dev-confirm offers
// to confirm in the open identity (identityPending) that every device
// valid here holds valid (Keystore.ConfirmHintFor).
func (u *UnlockedSlot) ConfirmHints() [][]byte {
	var out [][]byte
	for id := range u.SiblingStates() {
		if u.identityPending([]byte(id)) && u.Identity.ConfirmHintFor([]byte(id)) {
			out = append(out, []byte(id))
		}
	}
	return out
}
