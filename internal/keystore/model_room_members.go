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
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// MemberDangerType is the type of the knock by which a member of a room
// reports another member in danger to every other member's device.
const MemberDangerType = "member_danger"

// ErrNoRoomMember is returned when a knock goes to, or comes from, a room
// member this device does not hold for that room.
var ErrNoRoomMember = errors.New("keystore: not a member of that room")

// roomMember is a member of an open room as its host showed it.
type roomMember struct {
	identity []byte
	root     keymodel.RootPub
	device   keymodel.DevicePub
}

// NoteRoomMember records member m of room groupID, as shown by its host
// and already checked, so a member that is not a contact can be reached
// and heard about a member in danger while the room is open. This
// identity and its contacts are never recorded: their graph is known.
func (ks *Keystore) NoteRoomMember(groupID string, m keymodel.Member) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if groupID == "" || !m.Root.Valid() || !m.Cert.Device.Valid() || m.Cert.Root != m.Root.ID() {
		return
	}
	if bytes.Equal(m.Legacy.Identity, ks.IdentityPubKey()) || ks.findContactIdxByPubLocked(m.Legacy.Identity) >= 0 {
		return
	}
	if ks.roomMembers == nil {
		ks.roomMembers = map[string][]roomMember{}
	}
	list := ks.roomMembers[groupID]
	for i, rm := range list {
		if bytes.Equal(rm.identity, m.Legacy.Identity) {
			list[i] = roomMember{identity: rm.identity, root: m.Root, device: m.Cert.Device}
			return
		}
	}
	ks.roomMembers[groupID] = append(list, roomMember{identity: append([]byte(nil), m.Legacy.Identity...), root: m.Root, device: m.Cert.Device})
}

// ForgetRoom drops what this device holds of the members of room groupID,
// when the room closes.
func (ks *Keystore) ForgetRoom(groupID string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	delete(ks.roomMembers, groupID)
}

// roomMemberLocked returns the member of room groupID whose root is
// owner and whose device is dev. The caller holds ks.mu.
func (ks *Keystore) roomMemberLocked(groupID string, owner, dev keymodel.KeyID) (roomMember, bool) {
	for _, rm := range ks.roomMembers[groupID] {
		if rm.root.ID() == owner && rm.device.ID() == dev {
			return rm, true
		}
	}
	return roomMember{}, false
}

// SealMemberDanger seals, to the device member identityPub of room
// groupID is connected with, the knock reporting danger in danger: the
// member is a contact (its device taken from the contact's graph, dev)
// or a member recorded with NoteRoomMember. Returns the device's address
// and the knock's body.
func (ks *Keystore) SealMemberDanger(groupID string, identityPub []byte, dev keymodel.DevicePub, danger shared.DangerNotice) (addr, body string, err error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return "", "", err
	}
	known := ks.findContactIdxByPubLocked(identityPub) >= 0
	if !known {
		found := false
		for _, rm := range ks.roomMembers[groupID] {
			if bytes.Equal(rm.identity, identityPub) && rm.device.ID() == dev.ID() {
				found = true
				break
			}
		}
		if !found {
			return "", "", ErrNoRoomMember
		}
	}
	raw, err := json.Marshal(shared.KnockPayload{Type: MemberDangerType, GroupID: groupID, Danger: &danger})
	if err != nil {
		return "", "", err
	}
	env, err := keymodel.SealKnock(me, nil, nil, keymodel.KnockExtra{}, dev, raw, time.Now().UTC().Unix())
	if err != nil {
		return "", "", err
	}
	out, err := json.Marshal(shared.KnockEnvelope{Tag: env.Tag, Payload: env.Payload})
	if err != nil {
		return "", "", err
	}
	return ks.deviceAddressLocked(dev), string(out), nil
}

// openRoomMemberKnockLocked opens a knock whose tag names a room member
// that is not a contact: only a member_danger knock of a room where that
// member is recorded with that very device passes. The caller holds
// ks.mu.
func (ks *Keystore) openRoomMemberKnockLocked(opened keymodel.OpenedKnock) (shared.KnockPayload, error) {
	var kp shared.KnockPayload
	if err := json.Unmarshal(opened.Body, &kp); err != nil {
		return shared.KnockPayload{}, err
	}
	if kp.Type != MemberDangerType || kp.Danger == nil {
		return shared.KnockPayload{}, ErrKnockOwner
	}
	rm, ok := ks.roomMemberLocked(kp.GroupID, opened.Match.Owner, opened.From.ID())
	if !ok {
		return shared.KnockPayload{}, ErrKnockOwner
	}
	kp.FromIdentityPub = append([]byte(nil), rm.identity...)
	kp.DevicePub = append([]byte(nil), opened.From.Sign.Ed...)
	return kp, nil
}
