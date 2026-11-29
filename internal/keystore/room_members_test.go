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
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// ownMember returns ks as a room's host shows it to the other members.
func ownMember(t *testing.T, ks *Keystore) keymodel.Member {
	t.Helper()
	dev, err := ks.ModelDevicePub()
	if err != nil {
		t.Fatal(err)
	}
	_, enc, _, ok := ks.AuthorizeDevice(dev, nil)
	if !ok {
		t.Fatal("own device refused")
	}
	m, err := keymodel.DecodeMember(enc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestMemberDangerKnock: two members of a room that are not contacts
// reach each other only with the report of a member in danger, only
// while the room is open; any other knock from the member is dropped.
func TestMemberDangerKnock(t *testing.T) {
	alice, _ := New("alice")
	carol, _ := New("carol")
	am, cm := ownMember(t, alice), ownMember(t, carol)
	alice.NoteRoomMember("g1", cm)
	carol.NoteRoomMember("g1", am)

	danger := shared.DangerNotice{IdentityPub: bytes.Repeat([]byte{5}, 32), Host: true}
	addr, body, err := alice.SealMemberDanger("g1", carol.IdentityPubKey(), cm.Cert.Device, danger)
	if err != nil || addr == "" {
		t.Fatalf("seal: %q %v", addr, err)
	}
	kp, _, err := carol.OpenKnock([]byte(body))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if kp.Type != MemberDangerType || kp.GroupID != "g1" || kp.Danger == nil || !kp.Danger.Host ||
		!bytes.Equal(kp.Danger.IdentityPub, danger.IdentityPub) || !bytes.Equal(kp.FromIdentityPub, alice.IdentityPubKey()) {
		t.Fatalf("opened %+v", kp)
	}

	// Any other knock from the member is dropped.
	me, _ := keymodel.DeviceKeyFromBytes(alice.ModelDeviceKey)
	raw, _ := json.Marshal(shared.KnockPayload{Type: "probe_ping"})
	env, err := keymodel.SealKnock(me, nil, nil, keymodel.KnockExtra{}, cm.Cert.Device, raw, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := json.Marshal(shared.KnockEnvelope{Tag: env.Tag, Payload: env.Payload})
	if _, _, err := carol.OpenKnock(other); !errors.Is(err, ErrKnockOwner) {
		t.Fatalf("another knock from the member: %v", err)
	}

	// A report naming a room carol is not in with alice is dropped.
	_, wrong, err := alice.SealMemberDangerForTest("g2", cm.Cert.Device, danger)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := carol.OpenKnock([]byte(wrong)); !errors.Is(err, ErrKnockOwner) {
		t.Fatalf("report for another room: %v", err)
	}

	// Once the room is closed nothing from the member passes.
	carol.ForgetRoom("g1")
	if _, _, err := carol.OpenKnock([]byte(body)); err == nil {
		t.Fatal("report accepted after the room closed")
	}

	// Not a member of the room: nothing to seal.
	if _, _, err := alice.SealMemberDanger("g3", carol.IdentityPubKey(), cm.Cert.Device, danger); !errors.Is(err, ErrNoRoomMember) {
		t.Fatalf("seal to a non-member: %v", err)
	}
}
