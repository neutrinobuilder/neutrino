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
	"neutrino/internal/keymodel"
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
	if err := u.CheckNetPassword("wrong"); !errors.Is(err, ErrNetPassword) {
		t.Fatalf("CheckNetPassword with a wrong password: %v", err)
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
	if err := reopened.CheckNetPassword("net-secret"); !errors.Is(err, ErrNetPassword) {
		t.Fatal("the old device network password still opens the key")
	}
	if err := reopened.CheckNetPassword("new-net"); err != nil {
		t.Fatalf("CheckNetPassword with the new password: %v", err)
	}
	after, _ := reopened.Devices()
	if !bytes.Equal(before.NetKey.Ed, after.NetKey.Ed) || !bytes.Equal(before.NetKey.MLDSA, after.NetKey.MLDSA) {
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
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	listB, _, _ := b.SiblingSyncEntries()
	if _, _, err := a.MergeSiblings(pathA, append(listB, entriesX[0])); err != nil {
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
		if _, err := a.EndorseSibling(pathA, "net-secret", x); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	db, _ := b.Devices()
	signer, err := db.netSigner("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	cID := entriesC[0].DeviceID

	da0, _ := a.Devices()
	aSigner, _ := da0.netSigner("net-secret")
	cosignByA := func(p NetProof) NetProof {
		p.Cosigns = append(p.Cosigns, NetCosign{EmitterID: da0.DeviceID, Sig: aSigner.Sign(netProofMsg(p))})
		return p
	}

	detach := signNetProof(signer, NetActionDetach, db.DeviceID, cID, time.Time{}, nil)
	if removed, err := a.ReceiveExit(pathA, detach, db.DeviceID); err != nil || removed {
		t.Fatalf("a detach signed by B alone was applied: removed=%v err=%v", removed, err)
	}
	if da, _ := a.Devices(); len(da.DetachOrders) != 1 {
		t.Fatalf("the detach order is not kept to be confirmed: %d", len(da.DetachOrders))
	}
	forged := cosignByA(signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID, time.Time{}, nil))
	forged.Sig.Ed = append([]byte(nil), forged.Sig.Ed...)
	forged.Sig.Ed[0] ^= 1
	if removed, _ := a.ReceiveExit(pathA, forged, db.DeviceID); removed {
		t.Fatal("a forged remote nuke was applied")
	}
	nuke := signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID, time.Time{}, nil)
	if removed, _ := a.ReceiveExit(pathA, nuke, db.DeviceID); removed {
		t.Fatal("a remote nuke signed by B alone was applied")
	}
	if removed, err := a.ReceiveExit(pathA, cosignByA(nuke), db.DeviceID); err != nil || !removed {
		t.Fatalf("a remote nuke confirmed by the threshold was not applied: removed=%v err=%v", removed, err)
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

// TestPendingExit: a proof asked by a device not known yet, confirmed by
// A, waits, and applies once its signer is admitted, valid: B enters as A's third
// member endorsed by A and C, as the network threshold asks.
func TestPendingExit(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	pathC, c := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	db, _ := b.Devices()
	signer, _ := db.netSigner("net-secret")
	cID := entriesC[0].DeviceID
	nuke := signNetProof(signer, NetActionRemoteNuke, db.DeviceID, cID, time.Time{}, nil)
	da0, _ := a.Devices()
	aSigner, _ := da0.netSigner("net-secret")
	nuke.Cosigns = []NetCosign{{EmitterID: da0.DeviceID, Sig: aSigner.Sign(netProofMsg(nuke))}}
	if removed, err := a.ReceiveExit(pathA, nuke, cID); err != nil || removed {
		t.Fatalf("a proof by an unknown signer was applied: removed=%v err=%v", removed, err)
	}
	if da, _ := a.Devices(); len(da.PendingExits) != 1 {
		t.Fatalf("the proof is not waiting: %d pending", len(da.PendingExits))
	}
	if _, err := c.EndorseSibling(pathC, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	listC, _, _ := c.SiblingSyncEntries()
	var bFromC SiblingEntry
	for _, e := range listC {
		if bytes.Equal(e.DeviceID, entriesB[0].DeviceID) {
			bFromC = e
		}
	}
	if _, err := a.EndorseSibling(pathA, "net-secret", []SiblingEntry{bFromC}); err != nil {
		t.Fatal(err)
	}
	if st := a.SiblingStates()[string(entriesB[0].DeviceID)]; st != SiblingValid {
		t.Fatalf("B endorsed by A and C: %v", st)
	}
	if n, err := a.RetryPendingExits(pathA); err != nil || n != 1 {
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
				if _, err := x.u.EndorseSibling(x.path, "net-secret", entries[j]); err != nil {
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
// and a remote nuke is asked receives, once, the alerts and the states;
// the remote_nuke command waits for the network threshold to confirm it
// before it is queued for its target.
func TestNewSiblingGetsNetState(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	_, dd := newDevicesTestFile(t)
	_, e := newDevicesTestFile(t)
	entriesC, _, _ := c.SiblingSyncEntries()
	entriesD, _, _ := dd.SiblingSyncEntries()
	entriesE, _, _ := e.SiblingSyncEntries()
	for _, x := range [][]SiblingEntry{entriesC, entriesD} {
		if _, err := a.EndorseSibling(pathA, "net-secret", x); err != nil {
			t.Fatal(err)
		}
	}
	cID, dID, eID := entriesC[0].DeviceID, entriesD[0].DeviceID, entriesE[0].DeviceID
	if err := a.IssueRemoteNuke(pathA, "net-secret", dID, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := a.EmitAlert(pathA, cID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.MarkAlertDone(pathA, cID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesE); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, nd := range a.DeliveriesFor(eID) {
		kinds[nd.Kind]++
	}
	if kinds[DeliveryAlert] != 2 || kinds[DeliveryAlertDone] != 1 {
		t.Fatalf("deliveries for the new sibling: %v", kinds)
	}
	if _, ok := a.PendingRemoteNuke(dID); ok {
		t.Fatal("the remote_nuke command is queued before the threshold confirms it")
	}
	if err := a.IssueRemoteNuke(pathA, "net-secret", cID, time.Time{}); !errors.Is(err, ErrOrderThreshold) {
		t.Fatalf("remote nuke of C, which only A could confirm: %v", err)
	}
}

// TestSiblingContactsSnapshotCarriesIdentity: what another device of the
// identity receives carries the contact's identity.
func TestSiblingContactsSnapshotCarriesIdentity(t *testing.T) {
	ks, _ := New("alice")
	ks.AddContact(Contact{Username: "bob", IdentityPub: []byte("bob-identity-pub-0123456789abcde"), MLKEMPub: []byte("k"), MLDSAPub: []byte("d")})
	snap := ks.SiblingContactsSnapshot()
	if len(snap) != 1 || snap[0].Username != "bob" || string(snap[0].MLDSAPub) != "d" {
		t.Fatalf("snapshot: %+v", snap)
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
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	hb, ok, err := b.Heartbeat()
	if err != nil || !ok {
		t.Fatalf("Heartbeat: %v", err)
	}
	forged := hb
	forged.Ts = hb.Ts.Add(time.Hour)
	if got, _, _ := a.ReceiveHeartbeat(pathA, forged); got {
		t.Fatal("a heartbeat with a signature over another time was recorded")
	}
	if got, _, err := a.ReceiveHeartbeat(pathA, hb); err != nil || !got {
		t.Fatalf("a valid heartbeat was not recorded: %v", err)
	}
	if got, _, _ := a.ReceiveHeartbeat(pathA, hb); got {
		t.Fatal("the same heartbeat was recorded twice")
	}
	d, _ := a.Devices()
	i, _ := d.siblingIndex(hb.DeviceID)
	if !d.Siblings[i].LastSeen.Equal(hb.Ts) {
		t.Fatal("LastSeen not updated")
	}
	hbX, _, _ := x.Heartbeat()
	if got, _, _ := a.ReceiveHeartbeat(pathA, hbX); got {
		t.Fatal("an unknown device's heartbeat was recorded")
	}
}

// TestRelayedSignOfLifeEndsSilence: a silent sibling's newer sign of
// life carried by relayed device data ends its silence exactly as its
// own heartbeat does: it is reported back and kept for the question to
// the user; its next heartbeat brings nothing back again.
func TestRelayedSignOfLifeEndsSilence(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, b := newDevicesTestFile(t)
	entriesB, _, _ := b.SiblingSyncEntries()
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if ids, err := a.MarkSilentSiblings(pathA, time.Millisecond); err != nil || len(ids) != 1 {
		t.Fatalf("MarkSilentSiblings: %v %v", ids, err)
	}
	time.Sleep(2 * time.Millisecond)
	fresh, _, _ := b.SiblingSyncEntries()
	_, backs, err := a.MergeSiblings(pathA, fresh[:1])
	if err != nil {
		t.Fatal(err)
	}
	if len(backs) != 1 || !bytes.Equal(backs[0], fresh[0].DeviceID) {
		t.Fatalf("relayed sign of life: backs %x", backs)
	}
	if asks := a.ReturnedAsks(); len(asks) != 1 || !bytes.Equal(asks[0].DeviceID, fresh[0].DeviceID) {
		t.Fatalf("return not kept for the question: %+v", asks)
	}
	time.Sleep(2 * time.Millisecond)
	hb, _, _ := b.Heartbeat()
	if got, back, err := a.ReceiveHeartbeat(pathA, hb); err != nil || !got || back {
		t.Fatalf("heartbeat after the return: recorded %v back %v err %v", got, back, err)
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
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesC); err != nil {
		t.Fatal(err)
	}
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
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
	joins, _, err := a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataC}, entriesB[0].DeviceID)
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
	dataX := entriesX[0]
	cx := memberCert(dataX)
	cx.EndorseMember(dcp.MemberID(), signer)
	dataX.Endorsements = cx.Endorsements
	if joins, _, _ := a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataX}, entriesB[0].DeviceID); len(joins) != 0 {
		t.Fatal("X entered endorsed by a device A does not know")
	}
	da, _ := a.Devices()
	if len(da.PendingEntries) != 1 {
		t.Fatalf("X not waiting: %d pending", len(da.PendingEntries))
	}
	// C' arrives endorsed by B: C' enters, then X.
	sb, _ := b.Devices()
	bSigner, _ := sb.netSigner("net-secret")
	dataCP := entriesCP[0]
	ccp := memberCert(dataCP)
	ccp.EndorseMember(sb.MemberID(), bSigner)
	dataCP.Endorsements = ccp.Endorsements
	joins, _, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{dataCP}, entriesB[0].DeviceID)
	if len(joins) != 2 {
		t.Fatalf("chain not resolved: joins=%+v", joins)
	}

	// Relayed rename ignored, rename from the device itself taken.
	renamed := dataC
	renamed.Label = "renamed"
	_, _, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{renamed}, entriesB[0].DeviceID)
	if d, _ := a.Devices(); d.Siblings[mustIndex(t, d, dataC.DeviceID)].Label == "renamed" {
		t.Fatal("a relayed entry renamed a known device")
	}
	_, _, _ = a.ReceiveSiblingEntries(pathA, []SiblingEntry{renamed}, dataC.DeviceID)
	if d, _ := a.Devices(); d.Siblings[mustIndex(t, d, dataC.DeviceID)].Label != "renamed" {
		t.Fatal("the device itself could not rename itself")
	}

	// C, C' and X entered with B's endorsement alone while the network
	// already needs two: they wait for a confirmation, and the network
	// password never signs them by itself.
	for id, st := range a.SiblingStates() {
		if id != string(dataB.DeviceID) && st != SiblingToConfirm {
			t.Fatalf("a member endorsed by B alone is not to confirm: %v", st)
		}
	}
	signed, err := a.SignSiblings(pathA, "net-secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != 0 {
		t.Fatalf("the network password signed members to confirm: %v", signed)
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

// TestRestoredDeviceEntersWithNetworkThreshold: a device born from A's
// backup enters with the backup's invitation, which counts as A's
// endorsement: valid as the network's second member, to confirm as the
// third, where the network needs two, and it holds the network in A's
// order with itself last.
func TestRestoredDeviceEntersWithNetworkThreshold(t *testing.T) {
	restore := func(t *testing.T, a *UnlockedSlot) *UnlockedSlot {
		t.Helper()
		invite, err := a.NewInvite("net-secret")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.NewInvite("wrong"); !errors.Is(err, ErrNetPassword) {
			t.Fatalf("NewInvite with a wrong password: %v", err)
		}
		words, _ := a.Identity.Mnemonic()
		data, err := a.ExportBackupFile(&invite)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := ImportFromBackupFile(words, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := restored.OpenBackupInvite("wrong"); !errors.Is(err, ErrNetPassword) {
			t.Fatalf("OpenBackupInvite with a wrong password: %v", err)
		}
		if err := restored.OpenBackupInvite("net-secret"); err != nil {
			t.Fatal(err)
		}
		return newRestoreTestFile(t, filepath.Join(t.TempDir(), "restored"), restored)
	}
	ownState := func(u *UnlockedSlot) keymodel.State {
		d, _ := u.Devices()
		st, _ := d.network(time.Now()).State(d.MemberID(), time.Now().Unix())
		return st
	}

	_, a := newDevicesTestFile(t)
	r := restore(t, a)
	if st := ownState(r); st != keymodel.Valid {
		t.Fatalf("second member born from A's backup: %v", st)
	}

	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	r = restore(t, a)
	if st := ownState(r); st != keymodel.ToConfirm {
		t.Fatalf("third member born from A's backup: %v", st)
	}
	dr, _ := r.Devices()
	if len(dr.NetOrder) != 3 || !bytes.Equal(dr.NetOrder[2], dr.DeviceID) {
		t.Fatalf("restored device's order: %x", dr.NetOrder)
	}
	if got := r.SiblingStates(); got[string(entriesA[0].DeviceID)] != SiblingValid || got[string(entriesB[0].DeviceID)] != SiblingValid {
		t.Fatalf("A and B on the restored device: %v", got)
	}
	listR, _, _ := r.SiblingSyncEntries()
	if _, _, err := a.ReceiveSiblingEntries(pathA, listR[:1], listR[0].DeviceID); err != nil {
		t.Fatal(err)
	}
	if st := a.SiblingStates()[string(listR[0].DeviceID)]; st != SiblingToConfirm {
		t.Fatalf("restored device on A: %v", st)
	}
}

// TestRestoreWithoutOriginPassword: a device born from A's backup whose
// invitation was not opened with A's network password, or restored with
// no other device left, stays out of the sibling network: it adopts no
// entry of the backup and introduces itself to nobody.
func TestRestoreWithoutOriginPassword(t *testing.T) {
	_, a := newDevicesTestFile(t)
	invite, err := a.NewInvite("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	words, _ := a.Identity.Mnemonic()
	data, err := a.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	for _, allLost := range []bool{false, true} {
		restored, err := ImportFromBackupFile(words, data)
		if err != nil {
			t.Fatal(err)
		}
		if label, ok := restored.BackupOrigin(); !ok || label != a.Identity.DeviceLabel {
			t.Fatalf("BackupOrigin: %q %v", label, ok)
		}
		if allLost {
			if err := restored.OpenBackupInvite("net-secret"); err != nil {
				t.Fatal(err)
			}
			restored.RestoredAllLost()
		}
		r := newRestoreTestFile(t, filepath.Join(t.TempDir(), "restored"), restored)
		d, _ := r.Devices()
		if len(d.Introduce) != 0 || len(d.Siblings) != 0 {
			t.Fatalf("allLost=%v: device entered the network: introduce %d, siblings %d", allLost, len(d.Introduce), len(d.Siblings))
		}
		if r.Identity.ModelRestoreAsk != allLost {
			t.Fatalf("allLost=%v: ModelRestoreAsk %v", allLost, r.Identity.ModelRestoreAsk)
		}
	}
}

// TestRemoteNukeSinceSigned: the time a remote nuke declares is signed
// with the order: changing it makes the order invalid.
func TestRemoteNukeSinceSigned(t *testing.T) {
	_, d := newDevicesTestFile(t)
	dev, _ := d.Devices()
	signer, err := dev.netSigner("net-secret")
	if err != nil {
		t.Skip("no network key in the test file")
	}
	since := time.Now().Add(-time.Hour)
	p := signNetProof(signer, NetActionRemoteNuke, dev.DeviceID, []byte("target"), since, [][]byte{[]byte("a")})
	if !p.Since.Equal(since.UTC()) {
		t.Fatalf("since %v, want %v", p.Since, since)
	}
	if !dev.validProof(p) {
		t.Fatal("valid order rejected")
	}
	q := p
	q.Since = p.Since.Add(-24 * time.Hour)
	if dev.validProof(q) {
		t.Fatal("order with a changed time accepted")
	}
	q = p
	q.Legit = append(append([][]byte(nil), p.Legit...), []byte("b"))
	if dev.validProof(q) {
		t.Fatal("order with a changed list of legitimate members accepted")
	}
}

// TestInviteForwardedToNewSibling: a backup made while A was alone was
// never announced; when B enters, A hands it the invitation, and B
// records it on its own clock, issuer A.
func TestInviteForwardedToNewSibling(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)
	inv, err := a.NewInvite("net-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AnnounceInvite(pathA, inv); err != nil {
		t.Fatal(err)
	}
	entriesA, _, _ := a.SiblingSyncEntries()
	entriesB, _, _ := b.SiblingSyncEntries()
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatal(err)
	}
	var forwarded *NetDelivery
	for _, nd := range a.DeliveriesFor(entriesB[0].DeviceID) {
		if nd.Kind == DeliveryInvite {
			nd := nd
			forwarded = &nd
		}
	}
	if forwarded == nil || !bytes.Equal(forwarded.InviteIssuer, entriesA[0].DeviceID) {
		t.Fatalf("A's invitation not queued for B: %+v", forwarded)
	}
	if err := b.ReceiveInvite(pathB, forwarded.InviteIssuer, *forwarded.Invite); !errors.Is(err, errInviteIssuerUnknown) {
		t.Fatalf("issuer not known yet: %v", err)
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	if err := b.ReceiveInvite(pathB, forwarded.InviteIssuer, *forwarded.Invite); err != nil {
		t.Fatal(err)
	}
	d, _ := b.Devices()
	x, ok := d.inviteSeen(inv.Cert.Key)
	if !ok || !bytes.Equal(x.Issuer, entriesA[0].DeviceID) || x.At.Before(before) {
		t.Fatalf("B's record: %+v %v", x, ok)
	}
}

// TestNetSeizedLineage: removing B as seized from a time lists, in the
// signed order, the members A saw enter by then; the siblings B
// confirmed after that time are named to be confirmed again.
func TestNetSeizedLineage(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, b := newDevicesTestFile(t)
	_, c := newDevicesTestFile(t)
	entriesB, _, _ := b.SiblingSyncEntries()
	entriesC, _, _ := c.SiblingSyncEntries()
	for _, e := range [][]SiblingEntry{entriesB, entriesC} {
		if _, err := a.EndorseSibling(pathA, "net-secret", e); err != nil {
			t.Fatal(err)
		}
	}
	bID, cID := entriesB[0].DeviceID, entriesC[0].DeviceID
	since := time.Now().Add(-time.Hour)
	if err := a.withDevices(pathA, func(d *DeviceSection) (bool, error) {
		for i := range d.Siblings {
			switch {
			case bytes.Equal(d.Siblings[i].DeviceID, bID):
				d.Siblings[i].Admitted = since.Add(-time.Hour)
			case bytes.Equal(d.Siblings[i].DeviceID, cID):
				d.Siblings[i].Admitted = since.Add(time.Minute)
				d.Siblings[i].Endorsements = append(d.Siblings[i].Endorsements, keymodel.Endorsement{Signer: entriesB[0].Device.ID()})
			}
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := a.NetSeizedAfter(bID, since); len(got) != 1 || got[0] != entriesC[0].Label {
		t.Fatalf("siblings B confirmed after the time: %v", got)
	}
	d, _ := a.Devices()
	legit := d.legitBefore(bID, since)
	if len(legit) != 1 || !bytes.Equal(legit[0], d.DeviceID) {
		t.Fatalf("legitimate members: %x", legit)
	}
}

// TestRestoreAskMarksBackupOrigin: after a restore with the file, the
// questions on the identity's devices mark the device the backup came
// from, and only that one; after a restore from the words alone none is
// marked. The mark never travels in a backup and is cleared once the
// questions are answered.
func TestRestoreAskMarksBackupOrigin(t *testing.T) {
	_, a := newDevicesTestFile(t)
	words, _ := a.Identity.Mnemonic()
	data, err := a.ExportBackupFile(nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	tablet, err := ImportFromMnemonic(words, a.Identity.Username)
	if err != nil {
		t.Fatal(err)
	}
	rec := tablet.OwnDeviceRecord()
	rec.Label = "tablet"
	restored.AppendKnownDevice(rec)
	restored.EndorseDeviceRecord(rec)
	restored.RestoredAllLost()
	origin, _ := a.Identity.ModelDevice()
	devs := restored.RestoreAskDevices()
	if len(devs) < 2 {
		t.Fatalf("%d devices asked, want the origin and the tablet", len(devs))
	}
	for _, d := range devs {
		if d.BackupOrigin != (d.ID == origin.ID()) {
			t.Fatalf("device %q: marked %v, origin %v", d.Label, d.BackupOrigin, d.ID == origin.ID())
		}
	}

	plain, err := restored.backupPlain(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte(`"restore_origin"`)) {
		t.Fatal("restore_origin carried in a backup")
	}

	restored.RestoreAskDone(false)
	for _, d := range restored.RestoreAskDevices() {
		if d.BackupOrigin {
			t.Fatal("origin still marked after the questions")
		}
	}

	wordsOnly, err := ImportFromMnemonic(words, a.Identity.Username)
	if err != nil {
		t.Fatal(err)
	}
	wordsOnly.AppendKnownDevice(rec)
	wordsOnly.EndorseDeviceRecord(rec)
	for _, d := range wordsOnly.RestoreAskDevices() {
		if d.BackupOrigin {
			t.Fatalf("device %q marked after a restore from the words", d.Label)
		}
	}
}
