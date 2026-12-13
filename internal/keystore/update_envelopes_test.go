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
	"encoding/binary"
	"testing"

	"neutrino/internal/devchan"
	"neutrino/internal/keymodel"
)

func deviceKeys(t *testing.T, n int) []*keymodel.DeviceKey {
	t.Helper()
	out := make([]*keymodel.DeviceKey, n)
	for i := range out {
		k, err := keymodel.GenerateDeviceKey()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = k
	}
	return out
}

func pubsOf(keys []*keymodel.DeviceKey) []keymodel.DevicePub {
	out := make([]keymodel.DevicePub, len(keys))
	for i, k := range keys {
		out[i] = k.Public()
	}
	return out
}

// TestUpdateSizeHidesRecipients: an update for 1 device and one for 5
// devices, with 8 envelopes, have the same length and the same envelope
// count; every recipient opens its update, a device that is not one
// does not.
func TestUpdateSizeHidesRecipients(t *testing.T) {
	root := make([]byte, ed25519.PublicKeySize)
	emitter := []byte("emitter")
	keys := deviceKeys(t, 6)
	payload := []byte("state of the identity")
	one, err := sealForDevices(pubsOf(keys[:1]), 8, root, emitter, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	five, err := sealForDevices(pubsOf(keys[:5]), 8, root, emitter, 2, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != len(five) {
		t.Fatalf("lengths %d and %d", len(one), len(five))
	}
	if binary.BigEndian.Uint16(one) != 8 || binary.BigEndian.Uint16(five) != 8 {
		t.Fatalf("envelope counts %d and %d, want 8", binary.BigEndian.Uint16(one), binary.BigEndian.Uint16(five))
	}
	if len(five) != SealedUpdateSize(len(payload), 8) {
		t.Fatalf("length %d, SealedUpdateSize %d", len(five), SealedUpdateSize(len(payload), 8))
	}
	blob := devchan.Blob{EmitterID: emitter, Counter: 2, Content: five}
	for i, k := range keys[:5] {
		_, got, ok := openForDevice(k, blob)
		if !ok || !bytes.Equal(got, payload) {
			t.Fatalf("recipient %d did not open the update", i)
		}
	}
	if _, _, ok := openForDevice(keys[5], blob); ok {
		t.Fatal("a device that is not a recipient opened the update")
	}
}

// TestUpdateOverEnvelopes: with more recipients than envelopes the
// update carries one envelope per recipient, and every one opens it.
func TestUpdateOverEnvelopes(t *testing.T) {
	root := make([]byte, ed25519.PublicKeySize)
	keys := deviceKeys(t, 4)
	content, err := sealForDevices(pubsOf(keys), 2, root, []byte("e"), 1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint16(content); n != 4 {
		t.Fatalf("envelope count %d, want 4", n)
	}
	for i, k := range keys {
		if _, _, ok := openForDevice(k, devchan.Blob{EmitterID: []byte("e"), Counter: 1, Content: content}); !ok {
			t.Fatalf("recipient %d did not open the update", i)
		}
	}
}
