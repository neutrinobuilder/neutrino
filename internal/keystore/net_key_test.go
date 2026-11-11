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
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateFileRejectsReusedNetPassword(t *testing.T) {
	for _, pw := range []string{"pf", "real-secret", "duress-secret"} {
		real, _ := New("alice")
		duress, _ := New("alice-decoy")
		path := filepath.Join(t.TempDir(), "keystore")
		if _, err := CreateFile(path, "pf", "real-secret", "duress-secret", pw, real, duress, nil); err == nil {
			t.Fatalf("CreateFile accepted the device network password %q", pw)
		}
	}
}

// TestChangeNetPassword: the network key opens only with the current
// password, a change keeps its public halves, and the new password may
// not repeat the file or identity password.
func TestChangeNetPassword(t *testing.T) {
	path, u := newDevicesTestFile(t)
	before, _ := u.Devices()
	if _, err := u.NetSigner("wrong"); !errors.Is(err, ErrNetPassword) {
		t.Fatalf("NetSigner with a wrong password: %v", err)
	}
	if err := u.ChangeNetPassword(path, "wrong", "new-net"); !errors.Is(err, ErrNetPassword) {
		t.Fatalf("ChangeNetPassword with a wrong current password: %v", err)
	}
	if err := u.ChangeNetPassword(path, "net-secret", "real-secret"); err == nil {
		t.Fatal("ChangeNetPassword accepted the identity password")
	}
	if err := u.ChangeNetPassword(path, "net-secret", "new-net"); err != nil {
		t.Fatal(err)
	}
	reopened, ok, err := LoadAndUnlock(path, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: %v", err)
	}
	if _, err := reopened.NetSigner("net-secret"); !errors.Is(err, ErrNetPassword) {
		t.Fatal("the old device network password still opens the key")
	}
	if _, err := reopened.NetSigner("new-net"); err != nil {
		t.Fatalf("NetSigner with the new password: %v", err)
	}
	after, _ := reopened.Devices()
	if !bytes.Equal(before.NetPub, after.NetPub) || !bytes.Equal(before.NetMLDSAPub, after.NetMLDSAPub) {
		t.Fatal("the network key changed with its password")
	}
}

// TestEndorsementIsTransitive: A admits B, B admits C; A takes C from
// B's list because B endorsed it, while a device endorsed by nobody A
// knows stays out.
func TestEndorsementIsTransitive(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	_, x := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	entriesX, _, _ := x.SiblingSyncEntries()
	if err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	listB, _, _ := b.SiblingSyncEntries()
	if _, err := a.MergeSiblings(pathA, append(listB, entriesX[0])); err != nil {
		t.Fatal(err)
	}
	d, _ := a.Devices()
	if _, ok := d.siblingIndex(entriesC[0].DeviceID); !ok {
		t.Fatal("A did not take C, endorsed by B")
	}
	if _, ok := d.siblingIndex(entriesX[0].DeviceID); ok {
		t.Fatal("A took X, endorsed by no device it knows")
	}
}

// TestReceiveExit: a signed remote nuke removes its target at once and
// is queued for every other sibling but the one that delivered it; a
// forged one, or a detach of a sibling still alive here, does not.
func TestReceiveExit(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	_, e := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	entriesE, _, _ := e.SiblingSyncEntries()
	for _, x := range [][]SiblingEntry{entriesB, entriesC, entriesE} {
		if err := a.EndorseSibling(pathA, "net-secret", x); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	db, _ := b.Devices()
	signer, err := db.netSigner("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	cID := entriesC[0].DeviceID

	detach, _ := signNetProof(signer, NetActionDetach, db.DeviceID, cID)
	if removed, err := a.ReceiveExit(pathA, detach, db.DeviceID, time.Hour); err != nil || removed {
		t.Fatalf("a detach of a sibling alive here was applied: removed=%v err=%v", removed, err)
	}
	forged, _ := signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID)
	forged.Sig[0] ^= 1
	if removed, _ := a.ReceiveExit(pathA, forged, db.DeviceID, time.Hour); removed {
		t.Fatal("a forged remote nuke was applied")
	}
	nuke, _ := signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID)
	if removed, err := a.ReceiveExit(pathA, nuke, db.DeviceID, time.Hour); err != nil || !removed {
		t.Fatalf("a signed remote nuke was not applied: removed=%v err=%v", removed, err)
	}
	da, _ := a.Devices()
	if _, ok := da.siblingIndex(cID); ok || !da.isDetached(cID) {
		t.Fatal("C still a sibling after the remote nuke")
	}
	if got := a.DeliveriesFor(db.DeviceID); len(got) != 0 {
		t.Fatalf("A queued the proof back to B, which delivered it: %+v", got)
	}
	eID := entriesE[0].DeviceID
	got := a.DeliveriesFor(eID)
	if len(got) != 1 || got[0].Kind != DeliveryExit || got[0].Exit == nil || !bytes.Equal(got[0].Exit.TargetID, cID) {
		t.Fatalf("A does not relay the proof to E: %+v", got)
	}
	if err := a.AckDelivery(pathA, eID, got[0]); err != nil {
		t.Fatal(err)
	}
	if got := a.DeliveriesFor(eID); len(got) != 0 {
		t.Fatalf("the proof is still queued for E after its ack: %+v", got)
	}
}

// TestPendingExit: a proof signed by a device not known yet waits, and
// applies once its signer is admitted.
func TestPendingExit(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	if err := a.EndorseSibling(pathA, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	db, _ := b.Devices()
	signer, _ := db.netSigner("net-secret")
	cID := entriesC[0].DeviceID
	nuke, _ := signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID)
	if removed, err := a.ReceiveExit(pathA, nuke, cID, time.Hour); err != nil || removed {
		t.Fatalf("a proof by an unknown signer was applied: removed=%v err=%v", removed, err)
	}
	if da, _ := a.Devices(); len(da.PendingExits) != 1 {
		t.Fatalf("the proof is not waiting: %d pending", len(da.PendingExits))
	}
	if err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	if n, err := a.RetryPendingExits(pathA, time.Hour); err != nil || n != 1 {
		t.Fatalf("RetryPendingExits: n=%d err=%v", n, err)
	}
	if da, _ := a.Devices(); !da.isDetached(cID) || len(da.PendingExits) != 0 {
		t.Fatal("C did not leave once B was known")
	}
}

// TestAlertAndStates: a duress alarm by A for D reaches B, which queues
// it for C but not back to A nor to D; states signed by each device
// close the alert on every device that has them all, and the target
// leaves the network.
func TestAlertAndStates(t *testing.T) {
	type dev struct {
		path string
		u    *UnlockedSlot
		id   []byte
	}
	var devs []dev
	var entries [][]SiblingEntry
	for i := 0; i < 4; i++ {
		p, u := newDevicesTestFile(t)
		e, _, _ := u.SiblingSyncEntries()
		devs = append(devs, dev{p, u, e[0].DeviceID})
		entries = append(entries, e)
	}
	for i, x := range devs {
		for j := range devs {
			if i != j {
				if err := x.u.EndorseSibling(x.path, "net-secret", entries[j]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	a, b, c, dd := devs[0], devs[1], devs[2], devs[3]
	if err := a.u.EmitAlert(a.path, dd.id); err != nil {
		t.Fatal(err)
	}
	if got := a.u.DeliveriesFor(dd.id); len(got) != 0 {
		t.Fatalf("the alert is queued for its own target: %+v", got)
	}
	out := a.u.DeliveriesFor(b.id)
	if len(out) != 1 || out[0].Kind != DeliveryAlert {
		t.Fatalf("A deliveries for B: %+v", out)
	}
	isNew, opened, err := b.u.ReceiveAlert(b.path, out[0].Notices, a.id)
	if err != nil || !isNew || !opened {
		t.Fatalf("B ReceiveAlert: new=%v opened=%v err=%v", isNew, opened, err)
	}
	if isNew, _, _ := b.u.ReceiveAlert(b.path, out[0].Notices, c.id); isNew {
		t.Fatal("the same notice counted as new twice")
	}
	if got := b.u.DeliveriesFor(a.id); len(got) != 0 {
		t.Fatalf("B queued the alert back to A: %+v", got)
	}
	if got := b.u.DeliveriesFor(c.id); len(got) != 1 || got[0].Kind != DeliveryAlert {
		t.Fatalf("B does not relay the alert to C: %+v", got)
	}
	forged := out[0].Notices[0]
	forged.Sig = append([]byte(nil), forged.Sig...)
	forged.Sig[0] ^= 1
	if isNew, _, _ := c.u.ReceiveAlert(c.path, []AlertNotice{forged}, b.id); isNew {
		t.Fatal("a forged notice was taken")
	}
	if _, _, err := c.u.ReceiveAlert(c.path, out[0].Notices, b.id); err != nil {
		t.Fatal(err)
	}
	var states []AlertDone
	for _, x := range []dev{a, b, c} {
		if _, err := x.u.MarkAlertDone(x.path, dd.id); err != nil {
			t.Fatal(err)
		}
		d, _ := x.u.Devices()
		i, _ := d.alertIndex(dd.id)
		for _, s := range d.Alerts[i].Done {
			if bytes.Equal(s.DeviceID, x.id) {
				states = append(states, s)
			}
		}
	}
	for _, s := range states {
		if bytes.Equal(s.DeviceID, a.id) {
			continue
		}
		if _, err := a.u.ReceiveAlertDone(a.path, s, s.DeviceID); err != nil {
			t.Fatal(err)
		}
	}
	da, _ := a.u.Devices()
	if da.HasAlert(dd.id) && !da.isDetached(dd.id) {
		t.Fatal("the alert did not close on A with every state")
	}
	if !da.isDetached(dd.id) {
		t.Fatal("D did not leave the network on A")
	}
	if _, ok := da.alertIndex(dd.id); ok {
		t.Fatal("the closed alert is still open on A")
	}
}

// TestNewSiblingGetsNetState: a device admitted while an alert is open
// and a proof is known receives, once, the proof, the alert and the
// states.
func TestNewSiblingGetsNetState(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	_, dd := newDevicesTestFile(t)
	_, e := newDevicesTestFile(t)
	entriesC, _, _ := c.SiblingSyncEntries()
	entriesD, _, _ := dd.SiblingSyncEntries()
	entriesE, _, _ := e.SiblingSyncEntries()
	for _, x := range [][]SiblingEntry{entriesC, entriesD} {
		if err := a.EndorseSibling(pathA, "net-secret", x); err != nil {
			t.Fatal(err)
		}
	}
	cID, dID, eID := entriesC[0].DeviceID, entriesD[0].DeviceID, entriesE[0].DeviceID
	if err := a.IssueRemoteNuke(pathA, "net-secret", cID); err != nil {
		t.Fatal(err)
	}
	if err := a.EmitAlert(pathA, dID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.MarkAlertDone(pathA, dID); err != nil {
		t.Fatal(err)
	}
	if err := a.EndorseSibling(pathA, "net-secret", entriesE); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, nd := range a.DeliveriesFor(eID) {
		kinds[nd.Kind]++
	}
	if kinds[DeliveryAlert] != 2 || kinds[DeliveryAlertDone] != 1 {
		t.Fatalf("deliveries for the new sibling: %v", kinds)
	}
	if _, ok := a.PendingRemoteNuke(cID); !ok {
		t.Fatal("the remote_nuke command is not pending")
	}
}

// TestSiblingContactsSnapshotKeepsNoPrivateKey: what another device of
// the identity receives carries the contact's identity and the
// revocation certificates, never a private relationship key.
func TestSiblingContactsSnapshotKeepsNoPrivateKey(t *testing.T) {
	ks, _ := New("alice")
	peer := []byte("peer-device-pub-0123456789abcdef")
	ks.AddContact(Contact{Username: "bob", IdentityPub: []byte("bob-identity-pub-0123456789abcde"), MLKEMPub: []byte("k"), MLDSAPub: []byte("d"),
		Devices: map[string]*DeviceRelation{string(peer): {
			RelIdentityPriv: []byte("secret-1"), RelContentPriv: []byte("secret-2"), RelIdentityMLKEMPriv: []byte("secret-3"),
			RevokeIdentitySig: []byte("rev-1"), RevokeIdentitySigMLDSA: []byte("rev-2"), RevokeContentSig: []byte("rev-3"), RevokeContentSigMLDSA: []byte("rev-4"),
		}}})
	snap := ks.SiblingContactsSnapshot()
	if len(snap) != 1 || snap[0].Username != "bob" || string(snap[0].MLDSAPub) != "d" {
		t.Fatalf("snapshot: %+v", snap)
	}
	dev := snap[0].Devices[string(peer)]
	if dev == nil || string(dev.RevokeContentSigMLDSA) != "rev-4" {
		t.Fatal("revocation certificates missing")
	}
	if len(dev.RelIdentityPriv) != 0 || len(dev.RelContentPriv) != 0 || len(dev.RelIdentityMLKEMPriv) != 0 {
		t.Fatal("a private relationship key left the device")
	}
}

// TestReceiveHeartbeat: a sibling's sign of life is recorded only if
// signed by its device key and newer than the one held; an unknown
// device's is ignored.
func TestReceiveHeartbeat(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, b := newDevicesTestFile(t)
	_, x := newDevicesTestFile(t)
	entriesB, _, _ := b.SiblingSyncEntries()
	if err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	hb, ok, err := b.Heartbeat()
	if err != nil || !ok {
		t.Fatalf("Heartbeat: %v", err)
	}
	forged := hb
	forged.Ts = hb.Ts.Add(time.Hour)
	if got, _ := a.ReceiveHeartbeat(pathA, forged); got {
		t.Fatal("a heartbeat with a signature over another time was recorded")
	}
	if got, err := a.ReceiveHeartbeat(pathA, hb); err != nil || !got {
		t.Fatalf("a valid heartbeat was not recorded: %v", err)
	}
	if got, _ := a.ReceiveHeartbeat(pathA, hb); got {
		t.Fatal("the same heartbeat was recorded twice")
	}
	d, _ := a.Devices()
	i, _ := d.siblingIndex(hb.DeviceID)
	if !d.Siblings[i].LastSeen.Equal(hb.Ts) {
		t.Fatal("LastSeen not updated")
	}
	hbX, _, _ := x.Heartbeat()
	if got, _ := a.ReceiveHeartbeat(pathA, hbX); got {
		t.Fatal("an unknown device's heartbeat was recorded")
	}
}

// TestDeviceDataChain: data endorsed by a device not known yet waits
// and enters as soon as the endorser does; a relayed entry never
// renames a known device, the device itself does; SignSiblings signs
// only the devices not signed yet and queues them for every sibling.
func TestDeviceDataChain(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	if err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	if err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	listB, _, _ := b.SiblingSyncEntries()
	var dataB, dataC SiblingEntry
	for _, e := range listB {
		switch {
		case bytes.Equal(e.DeviceID, entriesB[0].DeviceID):
			dataB = e
		case bytes.Equal(e.DeviceID, entriesC[0].DeviceID):
			dataC = e
		}
	}

	_, x := newDevicesTestFile(t)
	entriesX, _, _ := x.SiblingSyncEntries()
	// A knows B; C arrives endorsed by B: admitted at once.
	joins, err := a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataC}, entriesB[0].DeviceID)
	if err != nil || len(joins) != 1 {
		t.Fatalf("C endorsed by known B: joins=%v err=%v", joins, err)
	}
	// X endorsed by C' (unknown here) waits in PendingEntries.
	_, cPrime := newDevicesTestFile(t)
	entriesCP, _, _ := cPrime.SiblingSyncEntries()
	dcp, _ := cPrime.Devices()
	signer, err := dcp.netSigner("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	en, _ := endorse(signer, dcp.DeviceID, entriesX[0])
	dataX := entriesX[0]
	dataX.Endorsements = []Endorsement{en}
	if joins, _ := a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataX}, entriesB[0].DeviceID); len(joins) != 0 {
		t.Fatal("X entered endorsed by a device A does not know")
	}
	da, _ := a.Devices()
	if len(da.PendingEntries) != 1 {
		t.Fatalf("X not waiting: %d pending", len(da.PendingEntries))
	}
	// C' arrives endorsed by B: C' enters, then X.
	sb, _ := b.Devices()
	bSigner, _ := sb.netSigner("net-secret")
	enCP, _ := endorse(bSigner, sb.DeviceID, entriesCP[0])
	dataCP := entriesCP[0]
	dataCP.Endorsements = []Endorsement{enCP}
	joins, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataCP}, entriesB[0].DeviceID)
	if len(joins) != 2 {
		t.Fatalf("chain not resolved: joins=%+v", joins)
	}

	// Relayed rename ignored, rename from the device itself taken.
	renamed := dataC
	renamed.Label = "renamed"
	_, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{renamed}, entriesB[0].DeviceID)
	if d, _ := a.Devices(); d.Siblings[mustIndex(t, d, dataC.DeviceID)].Label == "renamed" {
		t.Fatal("a relayed entry renamed a known device")
	}
	_, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{renamed}, dataC.DeviceID)
	if d, _ := a.Devices(); d.Siblings[mustIndex(t, d, dataC.DeviceID)].Label != "renamed" {
		t.Fatal("the device itself could not rename itself")
	}

	signed, err := a.SignSiblings(pathA, "net-secret")
	if err != nil {
		t.Fatal(err)
	}
	da, _ = a.Devices()
	if len(signed) != len(da.Siblings)-1 {
		t.Fatalf("signed %d devices, want every sibling but B (%d)", len(signed), len(da.Siblings)-1)
	}
	if again, _ := a.SignSiblings(pathA, "net-secret"); len(again) != 0 {
		t.Fatalf("signed again: %v", again)
	}
	if out, _ := a.EntriesFor(dataB.DeviceID); len(out) == 0 {
		t.Fatal("nothing queued for B")
	}
}

func mustIndex(t *testing.T, d DeviceSection, id []byte) int {
	t.Helper()
	i, ok := d.siblingIndex(id)
	if !ok {
		t.Fatal("sibling missing")
	}
	return i
}
