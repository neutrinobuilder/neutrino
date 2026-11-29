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
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"time"
)

// ExportBackupFileForTest returns ks's NTRINO01 backup file without
// sibling entries nor invite.
func ExportBackupFileForTest(ks *Keystore) ([]byte, error) {
	return ks.exportBackupFile(nil, nil)
}

// ExportQRPayloadForTest returns ks's NTRINO02 payload without sibling
// entries nor invite.
func ExportQRPayloadForTest(ks *Keystore) ([]byte, error) {
	return ks.encryptCompressedWith(nil, nil)
}

// ExportQRMultiForTest splits ks's NTRINO02 payload into NTR3 chunks.
func ExportQRMultiForTest(ks *Keystore) ([][]byte, error) {
	data, err := ExportQRPayloadForTest(ks)
	if err != nil {
		return nil, err
	}
	return ChunkBlob(data)
}

// SealMemberDangerForTest seals a member_danger knock for room groupID to
// dev without checking that dev's member is in that room.
func (ks *Keystore) SealMemberDangerForTest(groupID string, dev keymodel.DevicePub, danger shared.DangerNotice) (string, string, error) {
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return "", "", err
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
	return "", string(out), err
}
