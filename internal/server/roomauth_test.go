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

package server_test

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"sync"
	"testing"

	clienths "neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// testAuth is a host's keys for tests: its own device and the devices it
// accepts, each with the identity it belongs to. It opens no knock.
type testAuth struct {
	t       *testing.T
	host    *keymodel.DeviceKey
	devs    map[keymodel.KeyID][]byte
	members map[keymodel.KeyID]string
	// revoked holds the devices no longer valid (keymodel.KeyID → true).
	revoked sync.Map
}

func newTestDevice(t *testing.T) *keymodel.DeviceKey {
	t.Helper()
	k, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTestAuth(t *testing.T) *testAuth {
	return &testAuth{t: t, host: newTestDevice(t), devs: map[keymodel.KeyID][]byte{}, members: map[keymodel.KeyID]string{}}
}

// accept makes the host accept dev as a device of identity, shown to the
// other members as certified by a root of its own.
func (a *testAuth) accept(dev *keymodel.DeviceKey, identity []byte) {
	a.devs[dev.ID()] = append([]byte(nil), identity...)
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		a.t.Fatal(err)
	}
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		a.t.Fatal(err)
	}
	m, err := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: identity}}.Encode()
	if err != nil {
		a.t.Fatal(err)
	}
	a.members[dev.ID()] = m
}

func (a *testAuth) Authorize(d keymodel.DevicePub, _ []keymodel.DeviceCert) ([]byte, string, bool) {
	if _, gone := a.revoked.Load(d.ID()); gone {
		return nil, "", false
	}
	id, ok := a.devs[d.ID()]
	return id, a.members[d.ID()], ok
}

func (a *testAuth) StillValid(_ []byte, d keymodel.DevicePub) bool {
	_, gone := a.revoked.Load(d.ID())
	return !gone
}

func (a *testAuth) Device() (keymodel.DevicePub, error) { return a.host.Public(), nil }

func (a *testAuth) Sign(msg []byte) (keymodel.HybridSig, error) { return a.host.Sign(msg), nil }

func (a *testAuth) Open([]byte) (shared.KnockPayload, error) {
	return shared.KnockPayload{}, shared.ErrKnockUnknown
}

func (a *testAuth) OwnTag([]byte) bool { return false }
func (a *testAuth) Undelivered([]byte) {}

// clientAuth returns how dev enters the rooms of a: it accepts only a's
// host device.
func (a *testAuth) clientAuth(dev *keymodel.DeviceKey) clienths.DeviceAuth {
	host := a.host.Public()
	return clienths.DeviceAuth{
		Device:       dev.Public(),
		Sign:         func(msg []byte) (keymodel.HybridSig, error) { return dev.Sign(msg), nil },
		Open:         dev.Open,
		VerifyHost:   func(p keymodel.DevicePub) bool { return bytes.Equal(p.Sign.Ed, host.Sign.Ed) },
		VerifyMember: func([]byte, keymodel.Member) bool { return true },
	}
}

func mlkemKey() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }
