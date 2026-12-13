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
	"testing"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/keymodel"
)

// TestCheckSiblingCard: a card is taken only when its device key is
// certified by the identity's root and bound both ways to the file
// device of the sibling that emitted it, signed no further than the
// clock window ahead.
func TestCheckSiblingCard(t *testing.T) {
	now := time.Now().Unix()
	mkRoot := func(b byte) *keymodel.RootKey {
		r, err := keymodel.RootFromSeed(bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	mkDev := func() *keymodel.DeviceKey {
		k, err := keymodel.GenerateDeviceKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root, other := mkRoot(1), mkRoot(2)
	rootPub := root.Public()
	rid := rootPub.ID()
	dev, file, otherFile := mkDev(), mkDev(), mkDev()
	id, otherID := []byte("device-c"), []byte("device-x")
	emitter := SiblingEntry{DeviceID: id, Device: file.Public()}
	devPub := dev.Public()

	card := func(certRoot *keymodel.RootKey, signedID []byte, signer *keymodel.DeviceKey, recID []byte, ts int64) DeviceRecord {
		b := signBinding(dev, signer, rid, signedID, ts)
		return DeviceRecord{DeviceID: recID, ModelDevice: &devPub, ModelCerts: []keymodel.DeviceCert{keymodel.IssueCert(certRoot, devPub, now)}, Binding: b}
	}
	if !checkCard(card(root, id, file, id, now), rootPub, emitter, now) {
		t.Fatal("a valid card refused")
	}
	cases := map[string]DeviceRecord{
		"record of another device":          card(root, id, file, otherID, now),
		"device key of another file device": card(root, otherID, file, id, now),
		"claimed by another file device":    card(root, id, otherFile, id, now),
		"certified by another root":         card(other, id, file, id, now),
		"signed in the future":              card(root, id, file, id, now+keymodel.ClockWindow+60),
	}
	for name, c := range cases {
		if checkCard(c, rootPub, emitter, now) {
			t.Errorf("%s: card taken", name)
		}
	}
	noCert := card(root, id, file, id, now)
	noCert.ModelCerts = nil
	if checkCard(noCert, rootPub, emitter, now) {
		t.Error("card without certificate taken")
	}
	noBinding := card(root, id, file, id, now)
	noBinding.Binding = nil
	if checkCard(noBinding, rootPub, emitter, now) {
		t.Error("card without binding taken")
	}
}

// TestMergeRecordBinding: a relayed record of a sibling with no valid
// binding never replaces a bound one nor changes a device key; a bound
// record replaces an unbound one and an older bound one, never a later
// one.
func TestMergeRecordBinding(t *testing.T) {
	now := time.Now().Unix()
	ks, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.EnsureModel(time.Now()); err != nil {
		t.Fatal(err)
	}
	root, err := ks.openRootLocked("test")
	if err != nil {
		t.Fatal(err)
	}
	rid := root.ID()
	mkDev := func() *keymodel.DeviceKey {
		k, err := keymodel.GenerateDeviceKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := ks.ModelGraph.AddDevice(keymodel.IssueCert(root, k.Public(), now), now); err != nil && err != keymodel.ErrDuplicate {
			t.Fatal(err)
		}
		return k
	}
	id := []byte("sibling-c")
	file := func() *keymodel.DeviceKey {
		k, err := keymodel.GenerateDeviceKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}()
	bc := &BindingCheck{siblings: map[string]keymodel.DevicePub{string(id): file.Public()}, roots: []keymodel.KeyID{rid}, now: now}
	genuine, attacker := mkDev(), mkDev()
	rec := func(k *keymodel.DeviceKey, b *DeviceBinding, label string) DeviceRecord {
		p := k.Public()
		return DeviceRecord{DeviceID: id, ModelDevice: &p, Label: label, Binding: b}
	}
	keyOf := func() keymodel.KeyID {
		for _, r := range ks.KnownDevices {
			if bytes.Equal(r.DeviceID, id) {
				return r.ModelDevice.ID()
			}
		}
		t.Fatal("record missing")
		return keymodel.KeyID{}
	}

	ks.MergeKnownDevices([]DeviceRecord{rec(attacker, nil, "x")}, bc)
	if keyOf() != attacker.ID() {
		t.Fatal("a new device not taken as information")
	}
	ks.MergeKnownDevices([]DeviceRecord{rec(genuine, nil, "x")}, bc)
	if keyOf() != attacker.ID() {
		t.Fatal("an unbound record changed the device key")
	}
	ks.MergeKnownDevices([]DeviceRecord{rec(genuine, signBinding(genuine, file, rid, id, now-10), "c")}, bc)
	if keyOf() != genuine.ID() {
		t.Fatal("a bound record did not replace an unbound one")
	}
	forged := signBinding(attacker, attacker, rid, id, now)
	ks.MergeKnownDevices([]DeviceRecord{rec(attacker, forged, "x"), rec(attacker, nil, "x")}, bc)
	if keyOf() != genuine.ID() {
		t.Fatal("the attacker's record replaced the bound one")
	}
	ks.MergeKnownDevices([]DeviceRecord{rec(genuine, signBinding(genuine, file, rid, id, now-20), "old")}, bc)
	for _, r := range ks.KnownDevices {
		if bytes.Equal(r.DeviceID, id) && r.Label == "old" {
			t.Fatal("an older bound copy replaced a later one")
		}
	}
	ks.MergeKnownDevices([]DeviceRecord{rec(genuine, signBinding(genuine, file, rid, id, now), "new")}, bc)
	for _, r := range ks.KnownDevices {
		if bytes.Equal(r.DeviceID, id) && r.Label != "new" {
			t.Fatal("a later bound copy did not replace the earlier one")
		}
	}

	if ks.EndorseSiblingDevice(id, &BindingCheck{roots: bc.roots, now: now}) {
		t.Fatal("endorsed a record not checkable against a sibling entry")
	}
	if !ks.EndorseSiblingDevice(id, bc) {
		t.Fatal("bound record of a sibling not endorsed")
	}
}

// TestSiblingCardSealedToRoot: a card opens only under the key derived
// from its identity's root seed, and none of its envelopes opens for a
// device.
func TestSiblingCardSealedToRoot(t *testing.T) {
	key, wrong := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	content, err := sealCard(key, DefaultEnvelopes, bytes.Repeat([]byte{1}, 32), []byte("emitter"), 1, []byte(`{"record":{"device_id":"ZQ=="}}`))
	if err != nil {
		t.Fatal(err)
	}
	b := devchan.Blob{EmitterID: []byte("emitter"), Counter: 1, Content: content}
	if _, ok := openCard(key, b); !ok {
		t.Fatal("card does not open under its key")
	}
	if _, ok := openCard(wrong, b); ok {
		t.Fatal("card opens under another key")
	}
	k, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := openForDevice(k, b); ok {
		t.Fatal("a card envelope opens for a device")
	}
}

// TestBindingCheckAcceptsReplacedRoot: during a root substitution the
// check of device records accepts bindings under the new root and under
// the replaced one, until every device signs again under the new root.
func TestBindingCheckAcceptsReplacedRoot(t *testing.T) {
	path := t.TempDir() + "/keystore"
	real, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := u.Identity.RootPub()
	if err != nil {
		t.Fatal(err)
	}
	if roots := u.BindingCheck().roots; len(roots) != 1 || roots[0] != before.ID() {
		t.Fatalf("roots before the substitution: %v", roots)
	}
	seed, _, err := NewRootWords()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Identity.StartRootSubstitution(seed, nil); err != nil {
		t.Fatal(err)
	}
	after, err := u.Identity.RootPub()
	if err != nil {
		t.Fatal(err)
	}
	roots := u.BindingCheck().roots
	if len(roots) != 2 || roots[0] != after.ID() || roots[1] != before.ID() {
		t.Fatalf("roots during the substitution: %v, want new and replaced", roots)
	}
}
