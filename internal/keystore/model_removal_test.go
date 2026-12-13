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
	"strings"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// devicesOf returns n devices of one identity, each valid in the others'
// own graphs, as the siblings' records make them.
func devicesOf(t *testing.T, n int) []*Keystore {
	t.Helper()
	first, _ := New("alice")
	words, _ := first.Mnemonic()
	out := []*Keystore{first}
	for len(out) < n {
		data, err := out[0].exportBackupFile(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ImportFromBackupFile(words, data)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
		for round := 0; round < 3; round++ {
			for _, a := range out {
				for _, b := range out {
					if a != b {
						a.AppendKnownDevice(b.OwnDeviceRecord())
						a.EndorseDeviceRecord(b.OwnDeviceRecord())
					}
				}
			}
		}
	}
	now := time.Now().Unix()
	for _, a := range out {
		a.SetNetKind(transport.KindTor)
		for _, b := range out {
			me, _ := b.ModelDevice()
			if st, _ := a.ModelOwnGraph().State(me.ID(), now); st != keymodel.Valid {
				t.Fatalf("device not valid on a sibling: %v", st)
			}
		}
	}
	return out
}

// probe sends a probe_ping from ks to contact, which opens it.
func probe(t *testing.T, ks, contact *Keystore) {
	t.Helper()
	body, err := ks.SealKnockTo(contact.IdentityPubKey(), contact.DeviceAddress(contactDevice(t, contact)), shared.KnockPayload{Type: "probe_ping"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := contact.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
}

func contactDevice(t *testing.T, ks *Keystore) keymodel.DevicePub {
	t.Helper()
	me, err := ks.ModelDevice()
	if err != nil {
		t.Fatal(err)
	}
	return me.Public()
}

// TestRemovalWithThreshold: A asks to remove B as seized; bob, a contact,
// learns the request with A's next probe and holds B contested; once C
// asks too, B is revoked on bob. A's declaration lists as legitimate the
// devices B brought in before the time declared.
func TestRemovalWithThreshold(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	for _, d := range []*Keystore{b, c} {
		cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
		d.AddContact(cb)
	}
	probe(t, a, bob)
	probe(t, b, bob)
	probe(t, c, bob)
	bDev, _ := b.ModelDevice()
	stateOn := func() keymodel.State {
		c, _ := bob.GetContactByPub(a.IdentityPubKey())
		st, _ := c.ModelGraph.State(bDev.ID(), time.Now().Unix())
		return st
	}
	if st := stateOn(); st != keymodel.Valid {
		t.Fatalf("B on bob before: %v", st)
	}

	if err := a.RequestRemoval(bDev.ID(), keymodel.Seized, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.RequestRemoval(contactDevice(t, a).ID(), keymodel.Seized, time.Now()); err != ErrRemovalTarget {
		t.Fatalf("removal of this device itself: %v", err)
	}
	if d := a.ModelOwnGraph().Declarations(bDev.ID()); len(d) != 1 {
		t.Fatalf("declarations on B: %d", len(d))
	}
	probe(t, a, bob)
	if st := stateOn(); st != keymodel.Contested {
		t.Fatalf("B on bob with one request: %v", st)
	}

	// C learns A's request from A's news and adds its own.
	c.ApplyOwnNews(*a.OwnNews())
	if err := c.RequestRemoval(bDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	probe(t, c, bob)
	if st := stateOn(); st != keymodel.Revoked {
		t.Fatalf("B on bob with the threshold reached: %v", st)
	}
	for _, d := range c.OwnDevices() {
		if d.ID == bDev.ID() && (d.State != keymodel.Revoked || d.Removal != 2 || d.Threshold != 2) {
			t.Fatalf("B on C: %+v", d)
		}
	}
}

// TestRemovalPreview: a seizure of A declared from a time lists, as to
// confirm again, the devices A brought in that this device saw enter at
// that time or later, and only those.
func TestRemovalPreview(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	aDev, _ := a.ModelDevice()
	cDev, _ := c.ModelDevice()
	b.noteEnteredLocked(time.Now())
	b.ModelEntered[cDev.ID().String()] = time.Now().Add(-time.Hour).Unix()
	if got := b.RemovalPreview(aDev.ID(), time.Now().Add(-2*time.Hour)); len(got) != 1 || got[0].ID != cDev.ID() {
		t.Fatalf("seizure before C entered: %+v", got)
	}
	if got := b.RemovalPreview(aDev.ID(), time.Now().Add(-time.Minute)); len(got) != 0 {
		t.Fatalf("seizure after C entered: %+v", got)
	}
}

// TestContactForwardsRemoval: A asks to remove B; C has not heard of it.
// bob learns it from A's probe and, answering C's probe, forwards it to
// C, which adds it to its graph and reports it as new once; after C
// confirms it, the same forward reports nothing.
func TestContactForwardsRemoval(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
	c.AddContact(cb)
	probe(t, a, bob)
	probe(t, c, bob)
	got := make(chan []Forwarded, 4)
	c.OnForwarded = func(f []Forwarded) { got <- f }
	ackToC := func() {
		t.Helper()
		body, err := bob.SealKnockTo(c.IdentityPubKey(), c.DeviceAddress(contactDevice(t, c)), shared.KnockPayload{Type: "probe_ack"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.OpenKnock([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	bDev, _ := b.ModelDevice()
	aDev, _ := a.ModelDevice()
	if err := a.RequestRemoval(bDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	probe(t, a, bob)
	ackToC()
	select {
	case f := <-got:
		if len(f) != 1 || f[0].Kind != ForwardedRemoval || f[0].Device.ID != bDev.ID() || f[0].Requester.ID != aDev.ID() {
			t.Fatalf("forwarded: %+v", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("C never reported the forwarded removal")
	}
	if n := c.ModelOwnGraph().RemovalCount(bDev.ID(), time.Now().Unix()); n != 1 {
		t.Fatalf("A's request on C's graph: %d", n)
	}
	ackToC()
	select {
	case f := <-got:
		t.Fatalf("a known item reported again: %+v", f)
	case <-time.After(300 * time.Millisecond):
	}
	if len(c.PendingRemovals()) != 1 {
		t.Fatalf("pending on C: %+v", c.PendingRemovals())
	}
	if err := c.CosignRemoval(c.PendingRemovals()[0]); err != nil {
		t.Fatal(err)
	}
	if c.decisionsLocked().IsNew(keymodel.RemovalItem(a.ModelOwnGraph().RemovalRequests(bDev.ID())[0])) {
		t.Fatal("A's request is not decided on C after its confirmation")
	}
}

// TestRestoredDeviceLearnsGraphFromContacts: a device restored from the
// 24 words alone knows no other device of the identity and no device
// introduced it. The contact keeps its certificate, reports it once, and
// answers its probe with the certificates of the identity's devices;
// after the out-of-band confirmation of its fingerprint the contact
// accepts its knocks.
func TestRestoredDeviceLearnsGraphFromContacts(t *testing.T) {
	ds := devicesOf(t, 2)
	a, b := ds[0], ds[1]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
	b.AddContact(cb)
	probe(t, a, bob)
	probe(t, b, bob)

	words, _ := a.Mnemonic()
	r, err := ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	r.SetNetKind(transport.KindTor)
	r.AddContact(cb)
	if n := len(r.ModelOwnGraph().Devices()); n != 1 {
		t.Fatalf("restored device knows %d devices", n)
	}
	reported := make(chan string, 4)
	bob.OnContactToConfirm = func(name string, _ []byte) { reported <- name }
	replies := make(chan KnockTarget, 4)
	keys := DeviceKeys{KS: bob, OnToConfirm: func(t KnockTarget) { replies <- t }}
	ping := func() error {
		body, err := r.SealKnockTo(bob.IdentityPubKey(), bob.DeviceAddress(contactDevice(t, bob)), shared.KnockPayload{Type: "probe_ping"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = keys.Open([]byte(body))
		return err
	}
	if err := ping(); err == nil {
		t.Fatal("probe of a device to confirm accepted")
	}
	select {
	case name := <-reported:
		if c, _ := bob.GetContactByPub(a.IdentityPubKey()); name != c.DisplayName() {
			t.Fatalf("reported %q", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the new device to confirm was not reported")
	}
	var reply KnockTarget
	select {
	case reply = <-replies:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the device to confirm")
	}
	if _, _, err := r.OpenKnock([]byte(reply.Knock)); err != nil {
		t.Fatal(err)
	}
	g := r.ModelOwnGraph()
	for _, d := range []*Keystore{a, b} {
		me, _ := d.ModelDevice()
		if _, ok := g.Device(me.ID()); !ok {
			t.Fatal("restored device does not know a device of the identity")
		}
	}

	_ = ping()
	select {
	case name := <-reported:
		t.Fatalf("device reported again: %s", name)
	case <-time.After(300 * time.Millisecond):
	}
	pending := bob.ContactDevicesToConfirm(a.IdentityPubKey())
	if len(pending) != 1 || pending[0].Fingerprint != r.OwnFingerprint() {
		t.Fatalf("devices to confirm on bob: %+v, restored %s", pending, r.OwnFingerprint())
	}
	if err := bob.ConfirmContactDevice(a.IdentityPubKey(), pending[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := ping(); err != nil {
		t.Fatalf("probe of the confirmed device: %v", err)
	}
}

// TestThresholdRaisedAndLowered: five devices raise the threshold to 3
// by themselves; after two dismissed devices are removed, Neutrino
// proposes 2, which applies once three devices confirm it.
func TestThresholdRaisedAndLowered(t *testing.T) {
	ds := devicesOf(t, 5)
	sync := func() {
		for round := 0; round < 3; round++ {
			for _, a := range ds {
				a.RaiseThresholdIfDue()
				for _, b := range ds {
					if a != b {
						if n := a.OwnNews(); n != nil {
							b.ApplyOwnNews(*n)
						}
					}
				}
			}
		}
	}
	sync()
	for i, d := range ds {
		if s := d.ModelOwnGraph().Threshold(); s != 3 {
			t.Fatalf("device %d threshold %d after five devices", i, s)
		}
	}
	for _, target := range ds[3:] {
		tid, _ := target.ModelDevice()
		for _, d := range ds[:3] {
			if err := d.RequestRemoval(tid.ID(), keymodel.Dismissed, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	ds = ds[:3]
	sync()
	n, ok := ds[0].ThresholdProposal()
	if !ok || n != 2 {
		t.Fatalf("proposal %d %v", n, ok)
	}
	if err := ds[0].ProposeThreshold(n); err != nil {
		t.Fatal(err)
	}
	sync()
	for _, d := range ds[1:] {
		if _, _, ok := d.ThresholdToConfirm(); !ok {
			t.Fatal("proposal not to confirm on a sibling")
		}
		if err := d.CosignThreshold(); err != nil {
			t.Fatal(err)
		}
		sync()
	}
	for i, d := range ds {
		if s := d.ModelOwnGraph().Threshold(); s != 2 {
			t.Fatalf("device %d threshold %d after the lowering", i, s)
		}
	}
	if _, ok := ds[0].ThresholdProposal(); ok {
		t.Fatal("proposal again after the lowering")
	}
}

// TestReconfirmAfterSeizure: A brings in H, confirmed by A and B, after
// the time A is declared seized; once B and C remove A, H keeps only B's
// confirmation, is to confirm again on C, is not confirmed again just
// for being a sibling, and is valid once C confirms it.
func TestReconfirmAfterSeizure(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	time.Sleep(1100 * time.Millisecond)
	since := time.Now()
	time.Sleep(1100 * time.Millisecond)
	words, _ := a.Mnemonic()
	data, err := a.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	all := []*Keystore{a, b, c, h}
	admit := func() {
		for round := 0; round < 3; round++ {
			for _, x := range all {
				for _, y := range all {
					if x != y {
						x.AppendKnownDevice(y.OwnDeviceRecord())
						x.EndorseDeviceRecord(y.OwnDeviceRecord())
					}
				}
			}
		}
	}
	// The save of every device records when it saw each device enter.
	saved := func(at time.Time) {
		for _, x := range all {
			x.mu.Lock()
			x.noteEnteredLocked(at)
			x.mu.Unlock()
		}
	}
	saved(since.Add(-time.Second))
	admit()
	saved(time.Now())
	hid, _ := h.ModelDevice()
	aid, _ := a.ModelDevice()
	for _, d := range []*Keystore{b, c} {
		if err := d.RequestRemoval(aid.ID(), keymodel.Seized, since); err != nil {
			t.Fatal(err)
		}
	}
	share := func() {
		for _, x := range []*Keystore{b, c} {
			for _, y := range []*Keystore{b, c} {
				if x != y {
					if n := y.OwnNews(); n != nil {
						x.ApplyOwnNews(*n)
					}
				}
			}
		}
	}
	share()
	now := time.Now().Unix()
	if st, _ := c.ModelOwnGraph().State(aid.ID(), now); st != keymodel.Revoked {
		t.Fatalf("A not revoked: %v", st)
	}
	if st, _ := c.ModelOwnGraph().State(hid.ID(), now); st != keymodel.ToConfirm {
		t.Fatalf("H after the seizure of A: %v", st)
	}
	if len(b.ReconfirmAsks()) != 0 {
		t.Fatal("H to confirm again on B, which already confirmed it")
	}
	c.EndorseDeviceRecord(h.OwnDeviceRecord())
	asks := c.ReconfirmAsks()
	if len(asks) != 1 || asks[0].Device.ID != hid.ID() || asks[0].By.ID != aid.ID() {
		t.Fatalf("asks on C: %+v", asks)
	}
	if err := c.ReconfirmDevice(hid.ID()); err != nil {
		t.Fatal(err)
	}
	b.EndorseDeviceRecord(c.OwnDeviceRecord())
	for _, d := range []*Keystore{b, c} {
		if st, _ := d.ModelOwnGraph().State(hid.ID(), time.Now().Unix()); st != keymodel.Valid {
			t.Fatalf("H after C confirms it: %v", st)
		}
	}
}

// TestRefuseSelfRemoval: A asks to remove B, which is in the user's
// hands; B refuses, the refusal reaches A and C as an alert, and A,
// with B in hand, withdraws its request.
func TestRefuseSelfRemoval(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	bid, _ := b.ModelDevice()
	if err := a.RequestRemoval(bid.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.SelfRemoval(); ok {
		t.Fatal("removal of B to answer on A")
	}
	b.ApplyOwnNews(*a.OwnNews())
	ask, ok := b.SelfRemoval()
	if !ok || len(ask.Requesters) != 1 || ask.Kind != keymodel.Dismissed {
		t.Fatalf("ask on B: %+v %v", ask, ok)
	}
	if err := b.AnswerSelfRemoval(true); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.SelfRemoval(); ok {
		t.Fatal("removal still to answer after the refusal")
	}
	for _, d := range []*Keystore{a, c} {
		d.ApplyOwnNews(*b.OwnNews())
		d.ApplyOwnNews(*a.OwnNews())
	}
	alerts := c.RefusalAlerts()
	if len(alerts) != 1 || alerts[0].Device.ID != bid.ID() || len(alerts[0].Requesters) != 1 {
		t.Fatalf("alerts on C: %+v", alerts)
	}
	al := a.RefusalAlerts()
	if len(al) != 1 {
		t.Fatalf("alerts on A: %+v", al)
	}
	if err := a.AnswerRefusal(al[0], true); err != nil {
		t.Fatal(err)
	}
	if len(a.RefusalAlerts()) != 0 {
		t.Fatal("alert still open on A")
	}
	if n := a.ModelOwnGraph().RemovalCount(bid.ID(), time.Now().Unix()); n != 0 {
		t.Fatalf("request of A still counted: %d", n)
	}
}

// TestSeizedAsksOtherIdentity: a sibling marked lost or seized with
// another identity is asked about on this identity until this device asks
// its removal.
func TestSeizedAsksOtherIdentity(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b := ds[0], ds[1]
	since := time.Now().Add(-time.Hour)
	marks := []SeizedMark{{DeviceID: b.OwnDeviceRecord().DeviceID, Since: since}}
	asks := a.SeizedAsks(marks)
	bid, _ := b.ModelDevice()
	if len(asks) != 1 || asks[0].Device.ID != bid.ID() || !asks[0].Since.Equal(since) {
		t.Fatalf("asks: %+v", asks)
	}
	if err := a.RequestRemoval(bid.ID(), keymodel.Seized, since); err != nil {
		t.Fatal(err)
	}
	if len(a.SeizedAsks(marks)) != 0 {
		t.Fatal("still asked after the removal request")
	}
}

// TestRemovedStateOfIssuer: the state the user gave a device decides the
// line of a backup it made.
func TestRemovedStateOfIssuer(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	aid, _ := a.ModelDevice()
	sib := a.OwnDeviceRecord().DeviceID
	if _, ok := c.RemovedStateOf(sib); ok {
		t.Fatal("state of a device never asked to remove")
	}
	since := time.Now().Add(-time.Hour)
	for _, d := range []*Keystore{b, c} {
		if err := d.RequestRemoval(aid.ID(), keymodel.Seized, since); err != nil {
			t.Fatal(err)
		}
	}
	c.ApplyOwnNews(*b.OwnNews())
	st, ok := c.RemovedStateOf(sib)
	if !ok || !st.Revoked || st.Kind != keymodel.Seized || st.Since.Unix() != since.Unix() {
		t.Fatalf("state: %+v %v", st, ok)
	}
}

// TestVerifyFingerprintLines: the out-of-band verification lists the
// fingerprints of the contact's valid devices and this device's own,
// never a device still to confirm, whose fingerprint is the same root's.
func TestVerifyFingerprintLines(t *testing.T) {
	ds := devicesOf(t, 2)
	a, b := ds[0], ds[1]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	probe(t, a, bob)
	lines := strings.Join(bob.VerifyFingerprintLines(a.IdentityPubKey(), "alice"), "\n")
	for _, d := range []*Keystore{a, b} {
		if !strings.Contains(lines, d.OwnFingerprint()) {
			t.Fatalf("fingerprint %s missing:\n%s", d.OwnFingerprint(), lines)
		}
	}
	if fp := a.OwnSummaryNow().Fingerprint; fp == "" || fp != a.OwnFingerprint() {
		t.Fatalf("own summary fingerprint %q", fp)
	}
	if !strings.Contains(lines, bob.OwnFingerprint()) || !strings.Contains(lines, "alice") {
		t.Fatalf("own fingerprint or name missing:\n%s", lines)
	}

	words, _ := a.Mnemonic()
	r, err := ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	r.SetNetKind(transport.KindTor)
	cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
	r.AddContact(cb)
	body, err := r.SealKnockTo(bob.IdentityPubKey(), bob.DeviceAddress(contactDevice(t, bob)), shared.KnockPayload{Type: "probe_ping"})
	if err != nil {
		t.Fatal(err)
	}
	keys := DeviceKeys{KS: bob, OnToConfirm: func(KnockTarget) {}}
	_, _ = keys.Open([]byte(body))
	if len(bob.ContactDevicesToConfirm(a.IdentityPubKey())) != 1 {
		t.Fatal("the restored device is not to confirm on bob")
	}
	if strings.Contains(strings.Join(bob.VerifyFingerprintLines(a.IdentityPubKey(), "alice"), "\n"), r.OwnFingerprint()) {
		t.Fatal("a device to confirm is listed")
	}
}

// TestOwnDeviceStatus: a device of the own graph carries its expiry and
// its latest sign of life; a removal request "no longer in use or
// broken" marks it.
func TestOwnDeviceStatus(t *testing.T) {
	ds := devicesOf(t, 2)
	a, b := ds[0], ds[1]
	bDev, _ := b.ModelDevice()
	find := func() OwnDevice {
		for _, d := range a.OwnDevices() {
			if d.ID == bDev.ID() {
				return d
			}
		}
		t.Fatal("device not listed")
		return OwnDevice{}
	}
	d := find()
	if d.Dismissed || d.Expiry.IsZero() || d.LastSign.IsZero() {
		t.Fatalf("before the request: dismissed %v expiry %v last sign %v", d.Dismissed, d.Expiry, d.LastSign)
	}
	if err := a.RequestRemoval(bDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if d := find(); !d.Dismissed {
		t.Fatal("no longer in use not marked after the request")
	}
}
