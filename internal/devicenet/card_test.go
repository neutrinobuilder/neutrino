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

package devicenet

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// restoredFrom makes c host a's identity as a device restored from its
// words and backup: same root, a's graph, its own device key certified
// by the root and still to confirm. c knows none of the identity's
// devices.
func restoredFrom(t *testing.T, a, c *testNode) {
	t.Helper()
	ka, kc := a.u.Identity, c.u.Identity
	kc.AdoptIdentityKeysOf(ka)
	kc.ModelGraph = ka.ModelGraph.Clone()
	if _, err := kc.EnsureModel(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !kc.OwnDeviceToConfirm() {
		t.Fatal("the restored device is not to confirm")
	}
	if err := c.u.SaveSlot(c.path); err != nil {
		t.Fatal(err)
	}
}

// knowsDevice reports whether u's open identity knows sibling id's
// device for it, and its state in the own graph.
func knowsDevice(u *keystore.UnlockedSlot, id []byte) (keymodel.State, bool) {
	for _, rec := range u.Identity.KnownDevicesSnapshot() {
		if bytes.Equal(rec.DeviceID, id) && rec.ModelDevice != nil {
			return u.Identity.SiblingIdentityState(id)
		}
	}
	return 0, false
}

// TestSiblingCardReachesIdentity: C, restored into A's identity and to
// confirm in it, knows none of its devices. Its sibling card, shaped as
// an update, reaches A and, relayed by A, B; both take C's device as to
// confirm, D, which does not host the identity, learns nothing. The
// code shown on C, typed on A, then confirms C in the identity on A. C
// stops sending its card once valid in the identity.
func TestSiblingCardReachesIdentity(t *testing.T) {
	nodes := settledNetwork(t, 4)
	a, b, c, d := nodes[0], nodes[1], nodes[2], nodes[3]
	sameIdentity(t, a, b)
	restoredFrom(t, a, c)
	cID := ownEntry(t, c.u).DeviceID

	if !c.u.SiblingCardDue(time.Hour) {
		t.Fatal("no card due on a device to confirm")
	}
	before := blobsOf(c.u)
	c.dc.checkCard()
	if blobsOf(c.u) != before+1 {
		t.Fatal("no card emitted")
	}
	if c.u.SiblingCardDue(time.Hour) {
		t.Fatal("card due again right after its emission")
	}
	cd, _ := c.u.Devices()
	card := cd.Blobs[len(cd.Blobs)-1].Blob
	if n := int(binary.BigEndian.Uint16(card.Content)); n != keystore.DefaultEnvelopes {
		t.Fatalf("card with %d envelopes, want %d", n, keystore.DefaultEnvelopes)
	}
	// An update's sealed part is nonce, a power-of-two bucket of at
	// least 256 bytes, and tag.
	bucket := len(card.Content) - 2 - keystore.DefaultEnvelopes*keystore.EnvelopeSize - 12 - 16
	if bucket < 256 || bucket&(bucket-1) != 0 {
		t.Fatalf("card of %d bytes, not the size of an update", len(card.Content))
	}

	exchange(t, c, a, d)
	a.dc.tryUpdates()
	d.dc.tryUpdates()
	if st, ok := knowsDevice(a.u, cID); !ok || st != keymodel.ToConfirm {
		t.Fatalf("A after the card: known=%v state=%v", ok, st)
	}
	if !a.u.ConfirmableByCode()[string(cID)] {
		t.Fatal("A does not offer C for the code")
	}
	if _, ok := knowsDevice(d.u, cID); ok {
		t.Fatal("D, not hosting the identity, took the card")
	}
	for _, rec := range d.u.Identity.KnownDevicesSnapshot() {
		if bytes.Equal(rec.DeviceID, cID) {
			t.Fatal("D recorded C's device")
		}
	}

	exchange(t, a, b)
	b.dc.tryUpdates()
	if st, ok := knowsDevice(b.u, cID); !ok || st != keymodel.ToConfirm {
		t.Fatalf("B after the relayed card: known=%v state=%v", ok, st)
	}

	sealed, err := a.u.StartConfirmation(cID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := c.u.ConfirmationCode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.u.ConfirmSibling(a.path, testNetPassword, cID, code); err != nil {
		t.Fatal(err)
	}
	cDev, _ := c.u.Identity.ModelDevice()
	aDev, _ := a.u.Identity.ModelDevice()
	cert, ok := a.u.Identity.ModelGraph.Cert(cDev.ID())
	if !ok {
		t.Fatal("C's device missing from A's graph")
	}
	endorsed := false
	for _, e := range cert.Endorsements {
		if e.Signer == aDev.ID() {
			endorsed = true
		}
	}
	if !endorsed {
		t.Fatal("A did not confirm C in the identity after the code")
	}

	b.u.Identity.EndorseDeviceRecord(c.u.Identity.OwnDeviceRecord())
	kc := c.u.Identity
	kc.MergeSiblingCerts(a.u.Identity.OwnDeviceRecord())
	kc.MergeSiblingCerts(b.u.Identity.OwnDeviceRecord())
	if st, _ := kc.ModelGraph.State(cDev.ID(), time.Now().Unix()); st != keymodel.Valid {
		t.Fatalf("C with the confirmations of A and B is %v", st)
	}
	if c.u.SiblingCardDue(0) || c.u.SiblingCardDue(time.Nanosecond) {
		t.Fatal("card still due on a device valid in the identity")
	}
}

// TestSiblingCardRefreshed: an unchanged card is emitted again once half
// of the update expiry passed, so a sibling never keeps only an expired
// copy.
func TestSiblingCardRefreshed(t *testing.T) {
	nodes := settledNetwork(t, 2)
	a, c := nodes[0], nodes[1]
	restoredFrom(t, a, c)
	c.dc.checkCard()
	if c.u.SiblingCardDue(time.Hour) {
		t.Fatal("card due right after its emission")
	}
	c.u.Identity.SiblingCardAt = time.Now().Add(-31 * time.Minute)
	if !c.u.SiblingCardDue(time.Hour) {
		t.Fatal("card not due past half of the expiry")
	}
}

// TestSiblingCardWordsOnly: C, restored into A's identity from the words
// alone, holds only itself in its graph and sees itself valid. With the
// answer "other devices are left" it still sends its card, which A
// takes as to confirm; once C's graph holds A valid, the card stops.
// With no such answer it sends none.
func TestSiblingCardWordsOnly(t *testing.T) {
	nodes := settledNetwork(t, 2)
	a, c := nodes[0], nodes[1]
	kc := c.u.Identity
	kc.AdoptIdentityKeysOf(a.u.Identity)
	kc.ModelGraph = nil
	if _, err := kc.EnsureModel(time.Now()); err != nil {
		t.Fatal(err)
	}
	if c.u.SiblingCardDue(time.Hour) {
		t.Fatal("card due with no answer on other devices")
	}
	kc.RestoredWithOthers()
	if !c.u.SiblingCardDue(time.Hour) {
		t.Fatal("no card due after the answer \"other devices are left\"")
	}
	before := blobsOf(c.u)
	c.dc.checkCard()
	if blobsOf(c.u) != before+1 {
		t.Fatal("no card emitted")
	}
	exchange(t, c, a)
	a.dc.tryUpdates()
	cID := ownEntry(t, c.u).DeviceID
	if st, ok := knowsDevice(a.u, cID); !ok || st != keymodel.ToConfirm {
		t.Fatalf("A after the card: known=%v state=%v", ok, st)
	}

	a.u.Identity.EndorseDeviceRecord(kc.OwnDeviceRecord())
	kc.ModelGraph = a.u.Identity.ModelGraph.Clone()
	if st, _ := kc.ModelGraph.State(mustDev(t, c).ID(), time.Now().Unix()); st != keymodel.Valid {
		t.Fatalf("C confirmed by A is %v", st)
	}
	if c.u.SiblingCardDue(time.Nanosecond) || kc.ModelAwaitConfirm {
		t.Fatal("still awaiting confirmation with A valid in the graph")
	}
}

func mustDev(t *testing.T, nd *testNode) *keymodel.DeviceKey {
	t.Helper()
	k, err := nd.u.Identity.ModelDevice()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestRelayedRecordNeedsBinding: A, a valid device seized, holds the
// root and relays to B a record with C's DeviceID and a device key of
// its own, certified by the root. B confirms C with the code shown on
// C's screen: the attacker's key is not confirmed, as it is not bound
// to C's file device. C's own card then replaces it, and B confirms
// C's real device key.
func TestRelayedRecordNeedsBinding(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	restoredFrom(t, a, c)
	cID := ownEntry(t, c.u).DeviceID

	root, err := a.u.Identity.OpenRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	evil, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	evilPub := evil.Public()
	now := time.Now().Unix()
	if err := b.u.Identity.ModelGraph.AddDevice(keymodel.IssueCert(root, evilPub, now), now); err != nil {
		t.Fatal(err)
	}
	b.u.Identity.MergeKnownDevices([]keystore.DeviceRecord{{DeviceID: cID, Label: "C", ModelDevice: &evilPub}}, b.u.BindingCheck())

	sealed, err := b.u.StartConfirmation(cID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := c.u.ConfirmationCode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.u.ConfirmSibling(b.path, testNetPassword, cID, code); err != nil {
		t.Fatal(err)
	}
	endorsedBy := func(dev keymodel.KeyID) bool {
		bDev, _ := b.u.Identity.ModelDevice()
		cert, ok := b.u.Identity.ModelGraph.Cert(dev)
		if !ok {
			return false
		}
		for _, e := range cert.Endorsements {
			if e.Signer == bDev.ID() {
				return true
			}
		}
		return false
	}
	if endorsedBy(evilPub.ID()) {
		t.Fatal("B confirmed the attacker's key after typing C's code")
	}

	c.dc.checkCard()
	exchange(t, c, b)
	b.dc.tryUpdates()
	cDev, _ := c.u.Identity.ModelDevice()
	if !endorsedBy(cDev.ID()) {
		t.Fatal("B did not confirm C's real device key once its card arrived")
	}
	if endorsedBy(evilPub.ID()) {
		t.Fatal("B confirmed the attacker's key")
	}
}

// TestOwnBindingSignedAgain: the binding of this device's record is kept
// while root and file device key stay the same, and signed again when
// the root is substituted or the device leaves its network (new file
// device key).
func TestOwnBindingSignedAgain(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b := nodes[0], nodes[1]
	sameIdentity(t, a, b)
	first := a.u.OwnBoundRecord()
	if first.Binding == nil {
		t.Fatal("own record without binding")
	}
	if again := a.u.OwnBoundRecord(); again.Binding.Ts != first.Binding.Ts || again.Binding.Root != first.Binding.Root {
		t.Fatal("binding signed again with nothing changed")
	}

	startSubstitution(t, a, b)
	if rotated := a.u.OwnBoundRecord(); rotated.Binding.Root == first.Binding.Root {
		t.Fatal("binding not signed again under the new root")
	}

	if _, err := a.u.LeaveNetwork(a.path, testNetPassword); err != nil {
		t.Fatal(err)
	}
	d, _ := a.u.Devices()
	filePub, _ := d.DevicePub()
	left := a.u.OwnBoundRecord()
	if !filePub.Verify(keymodel.DeviceBindingDeviceMsg(left.Binding.Root, left.ModelDevice.ID(), left.Binding.Ts), left.Binding.DeviceSig) {
		t.Fatal("binding not signed again with the new file device key")
	}
}
