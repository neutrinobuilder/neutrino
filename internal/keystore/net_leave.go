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
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// Exit of a device from its network, ordered on the device itself with
// its network password. The device signs a leave notice with its
// current network key, then drops the whole network (siblings, detached
// devices, alerts, orders, invitations, deliveries, blobs), generates a
// new file device key and a new network key sealed under the same
// password, and founds a network of its own. Its DeviceID stays: it is
// in the identities of the file and in the records other devices of
// those identities hold. The new file device key gives the device
// channel a new address: the former siblings neither reach it nor take
// a sign of life of it as one of theirs. The notice travels with a copy
// of the former file device key (NetLeave), so the former siblings
// detach the device at once as left, not as silent, and keep it in the
// identities they share with it.

// ErrNetLeaveAlone reports a device with no sibling: it is alone in its
// network and has nothing to leave.
var ErrNetLeaveAlone = errors.New(i18n.T("keystore.err_net_leave_alone"))

// NetLeave is the leave notice of this device and what delivers it to
// the former siblings: the former file device key (Self) and their
// entries. Wipe it once delivered.
type NetLeave struct {
	Proof    NetProof
	Self     devchan.Self
	Siblings []SiblingEntry
}

// Wipe overwrites the former file device key.
func (l *NetLeave) Wipe() {
	clear(l.Self.Priv)
	clear(l.Self.MLDSASeed)
	l.Self = devchan.Self{}
}

// LeaveNetwork takes this device out of its network: with the network
// password, it signs the leave notice with the current network key,
// then replaces the devices section with a network of its own, under a
// new file device key and a new network key sealed under password,
// keeping the leave code to show (DeviceSection.LeaveCode). It returns
// the notice to deliver to the former siblings.
func (u *UnlockedSlot) LeaveNetwork(path, password string) (NetLeave, error) {
	var out NetLeave
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if len(d.Siblings) == 0 {
			return false, ErrNetLeaveAlone
		}
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		k, err := d.fileDevice()
		if err != nil {
			return false, err
		}
		fresh, err := newDeviceSection(d.DeviceID, d.DeviceLabel)
		if err != nil {
			return false, err
		}
		if err := fresh.sealNetKey(password); err != nil {
			return false, err
		}
		fresh.SlotPool = d.SlotPool
		fresh.UpdateSize, fresh.UpdateEnvelopes, fresh.NextEmpty = d.UpdateSize, d.UpdateEnvelopes, d.NextEmpty
		old := devchanSelfOf(d.DeviceID, k)
		out = NetLeave{
			Proof: signNetProof(signer, NetActionLeave, d.DeviceID, d.DeviceID, time.Time{}, nil),
			Self: devchan.Self{
				DeviceID:  append([]byte(nil), old.DeviceID...),
				Priv:      append(ed25519.PrivateKey(nil), old.Priv...),
				MLDSASeed: append([]byte(nil), old.MLDSASeed...),
			},
			Siblings: slices.Clone(d.Siblings),
		}
		fresh.LeaveCode = leaveCode(out.Proof)
		*d = fresh
		return true, nil
	})
	if err != nil {
		return NetLeave{}, err
	}
	return out, nil
}

// receiveLeave detaches the sibling that signed leave notice p with its
// own network key, as left: its proof stays with it, so data still
// carrying it never adds it back, and the notice goes on to the other
// siblings.
func (d *DeviceSection) receiveLeave(p NetProof, sender []byte) (removed, changed bool) {
	if !bytes.Equal(p.EmitterID, p.TargetID) {
		return false, false
	}
	i, ok := d.siblingIndex(p.EmitterID)
	if !ok || !d.Siblings[i].NetKey.Verify(netProofMsg(p), p.Sig) {
		return false, false
	}
	left := LeftNetwork{DeviceID: append([]byte(nil), p.TargetID...), Label: d.Siblings[i].Label, At: p.Ts, Code: leaveCode(p)}
	proof := p
	d.applyDetach(p.TargetID, &proof)
	d.dropDelivery(DeliveryExit, sender, p.TargetID, nil)
	d.Left = append(d.Left, left)
	return true, true
}

// LeftNetwork is a former sibling that left the network on its own at
// At: the user is asked whether it was them (LeftAsks), since whoever
// holds a seized device with its network password can take it out.
type LeftNetwork struct {
	DeviceID []byte    `json:"device_id"`
	Label    string    `json:"label,omitempty"`
	At       time.Time `json:"at"`
	// Code is the leave code shown on the device that left
	// (keymodel.LeaveCode), Attempts the wrong codes typed so far.
	Code     string `json:"code"`
	Attempts int    `json:"attempts,omitempty"`
}

// leaveCode is the leave code of leave notice p, shown on the device
// that left and typed on a former sibling.
func leaveCode(p NetProof) string {
	return keymodel.LeaveCode(append(netProofMsg(p), p.Sig.Ed...))
}

// CheckLeftCode checks the leave code typed for former sibling id:
// ErrConfirmCode when wrong, keymodel.ErrChallengeExhausted after
// keymodel.ChallengeAttempts wrong codes, when only "lost or seized" is
// left.
func (u *UnlockedSlot) CheckLeftCode(path string, id []byte, typed string) error {
	var res error
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		for i := range d.Left {
			x := &d.Left[i]
			if !bytes.Equal(x.DeviceID, id) {
				continue
			}
			if x.Attempts >= keymodel.ChallengeAttempts {
				res = keymodel.ErrChallengeExhausted
				return false, nil
			}
			if keymodel.CodeMatches(typed, x.Code) {
				return false, nil
			}
			x.Attempts++
			res = ErrConfirmCode
			if x.Attempts >= keymodel.ChallengeAttempts {
				res = keymodel.ErrChallengeExhausted
			}
			return true, nil
		}
		res = ErrConfirmCode
		return false, nil
	})
	if err != nil {
		return err
	}
	return res
}

// LeftAsks returns the former siblings that left the network on their
// own and that the user has not answered about yet.
func (u *UnlockedSlot) LeftAsks() []LeftNetwork {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	return append([]LeftNetwork(nil), d.Left...)
}

// LeftDone closes the question about former sibling id that left the
// network.
func (u *UnlockedSlot) LeftDone(path string, id []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		out := d.Left[:0]
		found := false
		for _, x := range d.Left {
			if bytes.Equal(x.DeviceID, id) {
				found = true
				continue
			}
			out = append(out, x)
		}
		d.Left = out
		return found, nil
	})
}

// leftItself reports whether id left the network on its own (a leave
// notice), not removed by the others: it stays in the identities it
// shares with this device.
func (d DeviceSection) leftItself(id []byte) bool {
	for _, x := range d.Detached {
		if bytes.Equal(x.DeviceID, id) {
			return x.Proof != nil && x.Proof.Kind == NetActionLeave
		}
	}
	return false
}

// LeftItself reports whether id left this device's network on its own.
func (d DeviceSection) LeftItself(id []byte) bool { return d.leftItself(id) }
