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
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

func newDeviceTestFile(t *testing.T, label string) (string, *keystore.UnlockedSlot) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keystore")
	real, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	real.SetDeviceLabel(label)
	duress, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := keystore.CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	return path, u
}

// testNetPassword is the device network password of every test file.
const testNetPassword = "net-secret"

// admit adds each of entries to u's sibling list, endorsed with u's
// network key, as /sec-indoor-sync does.
func admit(t *testing.T, u *keystore.UnlockedSlot, path string, entries ...keystore.SiblingEntry) {
	t.Helper()
	for _, e := range entries {
		if err := u.EndorseSibling(path, testNetPassword, []keystore.SiblingEntry{e}); err != nil {
			t.Fatal(err)
		}
	}
}

func ownEntry(t *testing.T, u *keystore.UnlockedSlot) keystore.SiblingEntry {
	t.Helper()
	entries, ok, err := u.SiblingSyncEntries()
	if err != nil || !ok {
		t.Fatalf("SiblingSyncEntries: ok=%v err=%v", ok, err)
	}
	return entries[0]
}

func siblingOf(u *keystore.UnlockedSlot, id []byte) (keystore.SiblingEntry, bool) {
	d, _ := u.Devices()
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return s, true
		}
	}
	return keystore.SiblingEntry{}, false
}

// TestDeviceHeartbeatExchange: B connects to A over the device channel
// and both refresh each other's sign of life; then A's round delivers
// to B the data of C, a sibling only A knew, and B takes it on A's
// endorsement, once.
func TestDeviceHeartbeatExchange(t *testing.T) {
	pathA, a := newDeviceTestFile(t, "A")
	pathB, b := newDeviceTestFile(t, "B")
	_, c := newDeviceTestFile(t, "C")
	entryA, entryB, entryC := ownEntry(t, a), ownEntry(t, b), ownEntry(t, c)
	admit(t, a, pathA, entryB, entryC)
	admit(t, b, pathB, entryA)
	time.Sleep(10 * time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dcA := &Channel{Session: a, KsPath: pathA}
	go dcA.serve(ln)
	defer ln.Close()

	var d net.Dialer
	dcB := &Channel{
		Session: b,
		KsPath:  pathB,
		Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return d.DialContext(ctx, n, ln.Addr().String())
		},
		AddressFromPub: func(ed25519.PublicKey) string { return "a.onion" },
	}
	self, ok := dcB.self()
	if !ok {
		t.Fatal("B self")
	}
	dcB.heartbeatTo(context.Background(), self, entryA)

	if got, ok := siblingOf(b, entryA.DeviceID); !ok || !got.LastSeen.After(entryA.LastSeen) {
		t.Fatalf("B did not refresh A's sign of life: %+v", got)
	}
	if _, ok := siblingOf(b, entryC.DeviceID); ok {
		t.Fatal("B learned C from its own heartbeat round")
	}

	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	var joins []keystore.SiblingJoin
	dcB.OnSiblingJoined = func(j keystore.SiblingJoin) { joins = append(joins, j) }
	go dcB.serve(lnB)
	dcA.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return d.DialContext(ctx, n, lnB.Addr().String())
	}
	dcA.AddressFromPub = func(ed25519.PublicKey) string { return "b.onion" }
	selfA, _ := dcA.self()
	dcA.heartbeatTo(context.Background(), selfA, entryB)
	if _, ok := siblingOf(b, entryC.DeviceID); !ok {
		t.Fatal("B did not learn C from A")
	}
	if len(joins) != 1 || joins[0].Label != "C" || joins[0].Presenter != "A" {
		t.Fatalf("joins = %+v, want C presented by A", joins)
	}
	if left, _ := a.EntriesFor(entryB.DeviceID); len(left) != 0 {
		t.Fatalf("A still has %d device data to deliver to B", len(left))
	}
	dcA.heartbeatTo(context.Background(), selfA, entryB)
	if len(joins) != 1 {
		t.Fatal("C announced twice")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, ok := siblingOf(a, entryB.DeviceID)
		if ok && got.LastSeen.After(entryB.LastSeen) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("A did not refresh B's sign of life: %+v", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestDeviceChannelRejectsStranger: a device missing from A's sibling
// list gets no heartbeat back.
func TestDeviceChannelRejectsStranger(t *testing.T) {
	pathA, a := newDeviceTestFile(t, "A")
	pathS, s := newDeviceTestFile(t, "S")
	entryA := ownEntry(t, a)
	admit(t, s, pathS, entryA)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dcA := &Channel{Session: a, KsPath: pathA}
	go dcA.serve(ln)
	defer ln.Close()

	var d net.Dialer
	dcS := &Channel{
		Session: s,
		KsPath:  pathS,
		Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return d.DialContext(ctx, n, ln.Addr().String())
		},
		AddressFromPub: func(ed25519.PublicKey) string { return "a.onion" },
	}
	self, _ := dcS.self()
	dcS.heartbeatTo(context.Background(), self, entryA)
	if got, _ := siblingOf(s, entryA.DeviceID); got.LastSeen.After(entryA.LastSeen) {
		t.Fatal("a stranger received A's heartbeat")
	}
	if d, _ := a.Devices(); len(d.Siblings) != 0 {
		t.Fatal("A learned a stranger")
	}
}

type testNode struct {
	path string
	u    *keystore.UnlockedSlot
	dc   *Channel
	ln   net.Listener
}

// newTestNetwork builds n devices that all know each other, each
// serving its device channel on a local TCP listener reached through
// the address derived from its device key.
func newTestNetwork(t *testing.T, n int) []*testNode {
	t.Helper()
	nodes := make([]*testNode, n)
	addrs := map[string]string{}
	for i := range nodes {
		path, u := newDeviceTestFile(t, string(rune('A'+i)))
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		nodes[i] = &testNode{path: path, u: u, ln: ln}
		d, _ := u.Devices()
		addrs[hex.EncodeToString(d.DevicePubKey())] = ln.Addr().String()
	}
	var dialer net.Dialer
	for _, nd := range nodes {
		var entries []keystore.SiblingEntry
		for _, other := range nodes {
			if other != nd {
				entries = append(entries, ownEntry(t, other.u))
			}
		}
		admit(t, nd.u, nd.path, entries...)
		nd.dc = &Channel{
			Session: nd.u,
			KsPath:  nd.path,
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				return dialer.DialContext(ctx, network, addrs[host])
			},
			AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) },
		}
		go nd.dc.serve(nd.ln)
	}
	return nodes
}

// exchange runs one heartbeat round from nd to its peers, waiting for
// each exchange to finish.
func exchange(t *testing.T, nd *testNode, peers ...*testNode) {
	t.Helper()
	self, _ := nd.dc.self()
	for _, p := range peers {
		nd.dc.heartbeatTo(context.Background(), self, ownEntry(t, p.u))
	}
}

func alertsOf(u *keystore.UnlockedSlot) []keystore.Alert {
	d, _ := u.Devices()
	return d.Alerts
}

func blobsOf(u *keystore.UnlockedSlot) int {
	d, _ := u.Devices()
	return len(d.Blobs)
}

// TestAlertPropagates: A alerts on D; the alert reaches C through B,
// every device but the target opens it, no device delivers it back to
// the one it came from, and every outbox empties once acknowledged.
func TestAlertPropagates(t *testing.T) {
	nodes := newTestNetwork(t, 4)
	a, b, c, d := nodes[0], nodes[1], nodes[2], nodes[3]
	dd, _ := d.u.Devices()
	if err := a.u.EmitAlert(a.path, dd.DeviceID); err != nil {
		t.Fatal(err)
	}

	exchange(t, a, b)
	if got := b.u.DeliveriesFor(ownEntry(t, a.u).DeviceID); len(got) != 0 {
		t.Fatalf("B queued the alert back to A: %+v", got)
	}
	exchange(t, b, c)
	for _, nd := range []*testNode{a, b, c} {
		al := alertsOf(nd.u)
		if len(al) != 1 || !bytes.Equal(al[0].TargetID, dd.DeviceID) {
			t.Fatalf("alert not open on device %s: %+v", nd.path, al)
		}
	}
	exchange(t, a, c, d)
	exchange(t, c, a, b)
	for i, nd := range []*testNode{a, b, c} {
		for _, p := range nodes {
			if got := nd.u.DeliveriesFor(ownEntry(t, p.u).DeviceID); len(got) != 0 {
				t.Fatalf("device %d still has deliveries: %+v", i, got)
			}
		}
	}
	if len(alertsOf(d.u)) != 0 {
		t.Fatal("the target received the alert")
	}
	if blobsOf(a.u)+blobsOf(b.u)+blobsOf(c.u) != 0 {
		t.Fatal("the alert travelled as a blob")
	}
}

// TestIdentityUpdatePropagates: A's identity update reaches C through
// B; B, which hosts the same identity, applies it once, C opens nothing,
// both acknowledge it the same way, and every device drops it once
// relayed and tried by its identities.
func TestIdentityUpdatePropagates(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	b.u.Identity.IdentityKey = append([]byte(nil), a.u.Identity.IdentityKey...)
	var mu sync.Mutex
	applied := map[*testNode][]keystore.Update{}
	for _, nd := range nodes {
		nd := nd
		nd.dc.UpdateState = func() ([]byte, bool) { return []byte("state"), true }
		nd.dc.ApplyUpdates = func(ups []keystore.Update) {
			mu.Lock()
			applied[nd] = append(applied[nd], ups...)
			mu.Unlock()
		}
	}
	if emitted, err := a.u.EmitUpdate(a.path, []byte("contacts of alice")); err != nil || !emitted {
		t.Fatalf("EmitUpdate: emitted=%v err=%v", emitted, err)
	}
	exchange(t, a, b)
	waitFor(t, "B tried the update", func() bool { return blobsTried(b.u) })
	exchange(t, b, c)
	waitFor(t, "C tried the update", func() bool { return blobsTried(c.u) })
	exchange(t, a, c)
	for i, nd := range nodes {
		if n := blobsOf(nd.u); n != 0 {
			t.Fatalf("device %d still holds %d blobs", i, n)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if ups := applied[b]; len(ups) != 1 || string(ups[0].Payload) != "contacts of alice" {
		t.Fatalf("B applied %+v", ups)
	}
	if len(applied[a])+len(applied[c]) != 0 {
		t.Fatal("an update was applied by a device not hosting the identity or by its emitter")
	}
}

// waitFor polls cond until it holds, failing after 5 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// blobsTried reports whether every blob u holds from a sibling carries
// a mark.
func blobsTried(u *keystore.UnlockedSlot) bool {
	d, _ := u.Devices()
	for _, sb := range d.Blobs {
		if !bytes.Equal(sb.Blob.EmitterID, d.DeviceID) && len(sb.Marks) == 0 {
			return false
		}
	}
	return true
}

// TestEmptyUpdatePropagates: an empty update is relayed like a real
// one, of the same length, and opens nowhere.
func TestEmptyUpdatePropagates(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	b.u.Identity.IdentityKey = append([]byte(nil), a.u.Identity.IdentityKey...)
	var opened atomic.Int32
	for _, nd := range nodes {
		nd.dc.UpdateState = func() ([]byte, bool) { return []byte("state"), true }
		nd.dc.ApplyUpdates = func(ups []keystore.Update) { opened.Add(int32(len(ups))) }
	}
	if _, err := a.u.EmitUpdate(a.path, []byte("real")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.u.EmitEmptyUpdate(a.path, 0); err != nil {
		t.Fatal(err)
	}
	da, _ := a.u.Devices()
	if len(da.Blobs) != 2 || len(da.Blobs[0].Blob.Content) != len(da.Blobs[1].Blob.Content) {
		t.Fatalf("real and empty update differ in length: %+v", da.Blobs)
	}
	exchange(t, a, b)
	waitFor(t, "B tried the updates", func() bool { return blobsTried(b.u) })
	exchange(t, b, c)
	waitFor(t, "C tried the updates", func() bool { return blobsTried(c.u) })
	if n := blobsOf(b.u) + blobsOf(c.u); n != 0 {
		t.Fatalf("B and C still hold %d blobs", n)
	}
	if n := opened.Load(); n != 1 {
		t.Fatalf("%d updates opened, want only the real one", n)
	}
}

// TestEmptyWaitBounds: W stays within its bounds whatever the sequence
// of real and empty updates, and the next empty update always falls
// between emptyMin and W from now.
func TestEmptyWaitBounds(t *testing.T) {
	nodes := newTestNetwork(t, 1)
	dc := nodes[0].dc
	for i := 0; i < 40; i++ {
		dc.afterBlob(true)
	}
	if dc.emptyW < emptyWMin {
		t.Fatalf("W below its bound: %v", dc.emptyW)
	}
	for i := 0; i < 40; i++ {
		dc.afterBlob(false)
	}
	if dc.emptyW > emptyWMax {
		t.Fatalf("W above its bound: %v", dc.emptyW)
	}
	now := time.Now()
	at := dc.scheduleEmpty()
	if at.Before(now.Add(emptyMin)) || at.After(now.Add(emptyWMax+time.Minute)) {
		t.Fatalf("next empty update at %v", at.Sub(now))
	}
	if got := nodes[0].u.NextEmptyUpdate(); !got.Equal(at.UTC()) {
		t.Fatalf("stored %v, scheduled %v", got, at)
	}
}

// TestRemoteNukeOverDeviceChannel: A issues a remote_nuke for B; B runs
// its nuke callback, A gets the acknowledgement and drops the command,
// and C receives the alert.
func TestRemoteNukeOverDeviceChannel(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	acked := make(chan string, 1)
	a.dc.OnNukeAck = func(label string) { acked <- label }

	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, "wrong", bd.DeviceID); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("IssueRemoteNuke with a wrong password: %v", err)
	}
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.u.PendingRemoteNuke(bd.DeviceID); !ok {
		t.Fatal("command not queued")
	}
	exchange(t, a, b, c)
	select {
	case <-nuked:
	case <-time.After(5 * time.Second):
		t.Fatal("the target never ran the nuke")
	}
	select {
	case label := <-acked:
		if label != "B" {
			t.Fatalf("ack label = %q, want B", label)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no acknowledgement")
	}
	if _, ok := a.u.PendingRemoteNuke(bd.DeviceID); ok {
		t.Fatal("command still pending after the acknowledgement")
	}
	if al := alertsOf(c.u); len(al) != 1 || !bytes.Equal(al[0].TargetID, bd.DeviceID) {
		t.Fatalf("C did not receive the alert: %+v", al)
	}
}

// TestRemoteNukeRelayedBySibling: A issues a remote_nuke for B without
// reaching it; C receives the command inside the alert and delivers it
// to B, which trusts A's signature whoever delivers it.
func TestRemoteNukeRelayedBySibling(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, c)
	if _, ok := c.u.PendingRemoteNuke(bd.DeviceID); !ok {
		t.Fatal("C did not take the command from the alert")
	}
	exchange(t, c, b)
	select {
	case <-nuked:
	case <-time.After(5 * time.Second):
		t.Fatal("the target never ran the command relayed by C")
	}
	if _, ok := c.u.PendingRemoteNuke(bd.DeviceID); ok {
		t.Fatal("C still holds the command after the acknowledgement")
	}
}

// TestSelfAlertDelivered: B's trigger announces itself; A opens the
// alert with origin self and reports it.
func TestSelfAlertDelivered(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	var opened [][]byte
	var mu sync.Mutex
	a.dc.OnAlertOpened = func(id []byte) {
		mu.Lock()
		opened = append(opened, id)
		mu.Unlock()
	}
	sa, ok := b.dc.PrepareSelfAlert()
	if !ok {
		t.Fatal("no self-alert prepared")
	}
	up := make(chan struct{})
	close(up)
	b.dc.DeliverSelfAlert(context.Background(), up, 10*time.Second, sa)
	bd, _ := b.u.Devices()
	al := alertsOf(a.u)
	if len(al) != 1 || !bytes.Equal(al[0].TargetID, bd.DeviceID) {
		t.Fatalf("A did not open the self-alert: %+v", al)
	}
	if n, _ := al[0].Primary(); n.Origin != keystore.AlertOriginSelf {
		t.Fatalf("origin = %q, want self", n.Origin)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 1 || !bytes.Equal(opened[0], bd.DeviceID) {
		t.Fatalf("onAlertOpened = %x", opened)
	}
}

// TestRemoteNukeFromStrangerIgnored: a device missing from B's sibling
// list cannot make B run its nuke.
func TestRemoteNukeFromStrangerIgnored(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	pathS, stranger := newDeviceTestFile(t, "S")
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }

	// The stranger knows B and queues a command for it; B does not know
	// the stranger.
	entryB := ownEntry(t, b.u)
	admit(t, stranger, pathS, entryB)
	if err := stranger.IssueRemoteNuke(pathS, testNetPassword, entryB.DeviceID); err != nil {
		t.Fatal(err)
	}
	sdc := &Channel{Session: stranger, KsPath: pathS, Dial: a.dc.Dial, AddressFromPub: a.dc.AddressFromPub}
	self, _ := sdc.self()
	sdc.heartbeatTo(context.Background(), self, entryB)
	select {
	case <-nuked:
		t.Fatal("a stranger triggered the nuke")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestAlertQueuesRevocationsOfHostedTarget: A issues a remote_nuke for
// B. On A and on C, whose identity B also hosts, B's identity device key
// is marked nuked at once (A) and on the alert's arrival (C), and saved;
// D, whose identity B does not host, marks nothing.
func TestAlertQueuesRevocationsOfHostedTarget(t *testing.T) {
	nodes := newTestNetwork(t, 4)
	a, b, c, d := nodes[0], nodes[1], nodes[2], nodes[3]
	bRec := keystore.DeviceRecord{DeviceID: b.u.Identity.DeviceID, DevicePub: b.u.Identity.DevicePub, Label: "B"}
	for _, nd := range []*testNode{a, c} {
		nd.u.Identity.AppendKnownDevice(bRec)
		if err := nd.u.SaveSlot(nd.path); err != nil {
			t.Fatal(err)
		}
	}

	if err := a.dc.IssueRemoteNuke(bRec.DeviceID, testNetPassword); err != nil {
		t.Fatal(err)
	}
	if !a.u.Identity.IsDeviceNuked(bRec.DevicePub) {
		t.Fatal("the issuer did not mark the target nuked")
	}
	if c.u.Identity.IsDeviceNuked(bRec.DevicePub) {
		t.Fatal("C marked the target before receiving the alert")
	}

	exchange(t, a, c, d)
	if !c.u.Identity.IsDeviceNuked(bRec.DevicePub) {
		t.Fatal("C did not mark the target on the alert's arrival")
	}
	if d.u.Identity.IsDeviceNuked(bRec.DevicePub) {
		t.Fatal("D marked a target that does not host its identity")
	}

	reopened, ok, err := keystore.LoadAndUnlock(c.path, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("reopen C: ok=%v err=%v", ok, err)
	}
	if !reopened.Identity.IsDeviceNuked(bRec.DevicePub) {
		t.Fatal("the mark was not saved")
	}
}

// TestAlertDoneStatesClose: A alerts on D; the alert stays open while
// only A and B are at state 1, C learns both states through the
// network and closes it with its own, the target's state is never
// needed, and A and B close it on receiving C's.
func TestAlertDoneStatesClose(t *testing.T) {
	nodes := newTestNetwork(t, 4)
	a, b, c, d := nodes[0], nodes[1], nodes[2], nodes[3]
	dd, _ := d.u.Devices()
	if err := a.u.EmitAlert(a.path, dd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b, c)

	var closedOnA []string
	a.dc.OnAlertClosed = func(label string) { closedOnA = append(closedOnA, label) }

	for _, nd := range []*testNode{a, b} {
		closed, err := nd.dc.MarkAlertDone(dd.DeviceID)
		if err != nil || closed {
			t.Fatalf("markAlertDone: closed=%v err=%v", closed, err)
		}
	}
	exchange(t, a, b)
	exchange(t, b, c)
	ac, _ := c.u.Devices()
	al := alertsOf(c.u)
	if len(al) != 1 {
		t.Fatalf("alert closed too early on C: %+v", al)
	}
	if done, total := ac.AlertProgress(al[0]); done != 2 || total != 3 {
		t.Fatalf("C progress = %d/%d, want 2/3", done, total)
	}
	if al[0].IsDone(ac.DeviceID) {
		t.Fatal("C at state 1 without marking the alert")
	}

	closed, err := c.dc.MarkAlertDone(dd.DeviceID)
	if err != nil || !closed {
		t.Fatalf("C did not close the alert: closed=%v err=%v", closed, err)
	}
	if _, err := c.dc.MarkAlertDone(dd.DeviceID); err == nil {
		t.Fatal("a closed alert was marked again")
	}

	exchange(t, c, a, b)
	for i, nd := range []*testNode{a, b, c} {
		if n := len(alertsOf(nd.u)); n != 0 {
			t.Fatalf("device %d still holds %d alerts", i, n)
		}
	}
	if len(closedOnA) != 1 || closedOnA[0] != "D" {
		t.Fatalf("onAlertClosed on A = %v, want [D]", closedOnA)
	}
	if len(alertsOf(d.u)) != 0 {
		t.Fatal("the target received the alert")
	}
}

// TestAlertsMergeByTarget: A and B alert on D independently; once the
// alerts crossed there is one alert per device, A's state survives the
// merge, and after closure a new alert on D merges into the closed one
// instead of reopening it.
func TestAlertsMergeByTarget(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, d := nodes[0], nodes[1], nodes[2]
	dd, _ := d.u.Devices()
	if err := a.u.EmitAlert(a.path, dd.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.dc.MarkAlertDone(dd.DeviceID); err != nil {
		t.Fatal(err)
	}
	if err := b.u.EmitAlert(b.path, dd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	for i, nd := range []*testNode{a, b} {
		al := alertsOf(nd.u)
		if len(al) != 1 {
			t.Fatalf("device %d holds %d alerts, want 1", i, len(al))
		}
		ad, _ := a.u.Devices()
		if !al[0].IsDone(ad.DeviceID) {
			t.Fatalf("device %d lost A's state in the merge", i)
		}
	}

	if closed, err := b.dc.MarkAlertDone(dd.DeviceID); err != nil || !closed {
		t.Fatalf("B did not close the alert: closed=%v err=%v", closed, err)
	}
	exchange(t, b, a)
	if len(alertsOf(a.u)) != 0 {
		t.Fatal("alert still open on A")
	}

	if err := a.u.EmitAlert(a.path, dd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	if len(alertsOf(a.u)) != 0 || len(alertsOf(b.u)) != 0 {
		t.Fatal("a closed alert was reopened")
	}
}

// TestDetachSibling: A detaches C; B learns it from A, reports it, drops
// C from its list and its KnownDevices and marks C's device key nuked;
// C's own sibling list never adds it back, and C can no longer connect.
func TestDetachSibling(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	cRec := keystore.DeviceRecord{DeviceID: c.u.Identity.DeviceID, DevicePub: c.u.Identity.DevicePub, Label: "C"}
	for _, nd := range []*testNode{a, b} {
		nd.u.Identity.AppendKnownDevice(cRec)
		if err := nd.u.SaveSlot(nd.path); err != nil {
			t.Fatal(err)
		}
	}
	var detachedOnB []string
	b.dc.OnDetached = func(label string) { detachedOnB = append(detachedOnB, label) }

	if err := a.dc.DetachSibling(cRec.DeviceID, testNetPassword); err == nil {
		t.Fatal("a sibling alive within sibling_detach_after was detached")
	}
	silent := func() time.Duration { return 0 }
	a.dc.DetachAfter, b.dc.DetachAfter = silent, silent
	if err := a.dc.DetachSibling(cRec.DeviceID, "wrong"); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("detach with a wrong password: %v", err)
	}
	if err := a.dc.DetachSibling(cRec.DeviceID, testNetPassword); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	for i, nd := range []*testNode{a, b} {
		if _, ok := siblingOf(nd.u, cRec.DeviceID); ok {
			t.Fatalf("device %d still lists C", i)
		}
		if !nd.u.Identity.IsDeviceNuked(cRec.DevicePub) {
			t.Fatalf("device %d did not mark C's device key nuked", i)
		}
		if len(nd.u.Identity.KnownDevicesSnapshot()) != 0 {
			t.Fatalf("device %d still has C among its known devices", i)
		}
	}
	if len(detachedOnB) != 1 || detachedOnB[0] != "C" {
		t.Fatalf("onDetached on B = %v, want [C]", detachedOnB)
	}

	if err := b.u.EndorseSibling(b.path, testNetPassword, []keystore.SiblingEntry{ownEntry(t, c.u)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := siblingOf(b.u, cRec.DeviceID); ok {
		t.Fatal("C was added back from its own entry")
	}
	if err := b.u.DetachSibling(b.path, testNetPassword, cRec.DeviceID, 0); err == nil {
		t.Fatal("a detached device was detached again")
	}

	cd, _ := c.u.Devices()
	before := cd.Siblings[0].LastSeen
	exchange(t, c, a)
	ad, _ := a.u.Devices()
	if _, ok := siblingOf(a.u, cRec.DeviceID); ok || len(ad.Siblings) != 1 {
		t.Fatal("A accepted C after the detach")
	}
	cd, _ = c.u.Devices()
	if !cd.Siblings[0].LastSeen.Equal(before) {
		t.Fatal("C completed an exchange with A after the detach")
	}
}

// TestDuressProbeIssuesAlert: while B's device service answers, A
// raises no alarm; once B's device service is gone and its decoy
// answers, A issues an alert for B, without a remote_nuke command, and
// probes it no more.
func TestDuressProbeIssuesAlert(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	bEntry, _ := siblingOf(a.u, ownEntry(t, b.u).DeviceID)
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoyLn.Close()
	go func() {
		for {
			c, err := decoyLn.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	deviceUp := true
	var dialer net.Dialer
	a.dc.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		switch host {
		case hex.EncodeToString(bEntry.DuressPub):
			return dialer.DialContext(ctx, network, decoyLn.Addr().String())
		case hex.EncodeToString(bEntry.DevicePub):
			if deviceUp {
				return dialer.DialContext(ctx, network, b.ln.Addr().String())
			}
		}
		return nil, errors.New("unreachable")
	}
	var alarms [][]byte
	a.dc.OnAlertOpened = func(id []byte) { alarms = append(alarms, id) }

	a.dc.duressProbe(context.Background(), bEntry)
	if len(alertsOf(a.u)) != 0 || len(alarms) != 0 {
		t.Fatal("alarm raised while the device service answers")
	}

	deviceUp = false
	a.dc.duressProbe(context.Background(), bEntry)
	al := alertsOf(a.u)
	if len(al) != 1 || !bytes.Equal(al[0].TargetID, bEntry.DeviceID) {
		t.Fatalf("no alert for B: %+v", al)
	}
	if len(alarms) != 1 || !bytes.Equal(alarms[0], bEntry.DeviceID) {
		t.Fatalf("alarms = %x, want B", alarms)
	}
	if _, ok := a.u.PendingRemoteNuke(bEntry.DeviceID); ok {
		t.Fatal("the duress alarm queued a remote_nuke command")
	}
	if d, _ := a.u.Devices(); !d.HasAlert(bEntry.DeviceID) {
		t.Fatal("B would be probed again")
	}
}

// TestBackupBirthIntroduces: B is restored from A's backup. B knows A
// as a sibling and as a known device of the identity, and has A to
// Introduce itself to; A rejects B until it merges B's entry, signed by
// the backup's invitation (what the introduction's device_sync does),
// then a round clears the introduction. A second device restored from
// the same backup, made for one device, is not admitted.
func TestBackupBirthIntroduces(t *testing.T) {
	nodes := newTestNetwork(t, 1)
	a := nodes[0]
	ad, _ := a.u.Devices()
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invite, err := a.u.NewInvite(testNetPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	data, err := a.u.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	duress, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	pathB := filepath.Join(t.TempDir(), "keystore")
	ub, err := keystore.CreateFile(pathB, "pf", "real-secret", "duress-secret", "net-secret", ks, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	bd, _ := ub.Devices()
	if _, ok := siblingOf(ub, ad.DeviceID); !ok {
		t.Fatal("B does not list A as a sibling")
	}
	if len(bd.Introduce) != 1 || !bytes.Equal(bd.Introduce[0], ad.DeviceID) {
		t.Fatalf("B's introductions = %x, want A", bd.Introduce)
	}
	known := ub.Identity.KnownDevicesSnapshot()
	if len(known) != 1 || !bytes.Equal(known[0].DeviceID, ad.DeviceID) {
		t.Fatalf("B's known devices = %+v, want A", known)
	}

	var dialer net.Dialer
	b := &Channel{
		Session: ub,
		KsPath:  pathB,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, a.ln.Addr().String())
		},
		AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) },
	}
	self, _ := b.self()
	aEntry, _ := siblingOf(ub, ad.DeviceID)
	b.heartbeatTo(context.Background(), self, aEntry)
	if bd, _ := ub.Devices(); len(bd.Introduce) != 1 {
		t.Fatal("introduction cleared while A does not know B")
	}

	if _, err := a.u.MergeSiblings(a.path, []keystore.SiblingEntry{ownEntry(t, ub)}); err != nil {
		t.Fatal(err)
	}
	b.heartbeatTo(context.Background(), self, aEntry)
	if bd, _ := ub.Devices(); len(bd.Introduce) != 0 {
		t.Fatal("introduction not cleared after a successful handshake")
	}
	if got, ok := siblingOf(ub, ad.DeviceID); !ok || len(got.Endorsements) == 0 {
		t.Fatal("B did not endorse A's entry")
	}

	ks2, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	duress2, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	pathC := filepath.Join(t.TempDir(), "keystore")
	uc, err := keystore.CreateFile(pathC, "pf", "real-secret", "duress-secret", "net-secret", ks2, duress2, nil)
	if err != nil {
		t.Fatal(err)
	}
	cd, _ := uc.Devices()
	if _, err := a.u.MergeSiblings(a.path, []keystore.SiblingEntry{ownEntry(t, uc)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := siblingOf(a.u, cd.DeviceID); ok {
		t.Fatal("a backup made for one device admitted a second one")
	}
}

// TestRemoteNukeInHeartbeatReply: A holds a remote_nuke for B; B
// contacts A, receives the command in A's heartbeat reply, confirms it
// and runs the nuke; A drops the command and reports the confirmation.
func TestRemoteNukeInHeartbeatReply(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	acked := make(chan string, 1)
	a.dc.OnNukeAck = func(label string) { acked <- label }

	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, b, a)
	select {
	case <-nuked:
	case <-time.After(5 * time.Second):
		t.Fatal("the target never ran the nuke")
	}
	select {
	case label := <-acked:
		if label != "B" {
			t.Fatalf("ack label = %q, want B", label)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no confirmation")
	}
	if _, ok := a.u.PendingRemoteNuke(bd.DeviceID); ok {
		t.Fatal("command still pending after the confirmation")
	}
	if reached, _ := RotationQuorum(b.dc, b.u); reached != 0 {
		t.Fatalf("a sibling that handed a command must not count as reached, got %d", reached)
	}
}

// TestRotationQuorum: a rotation of the relationship keys needs more
// than half of the siblings reached by this device; without siblings
// it is always allowed.
func TestRotationQuorum(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	if err := CheckRotationQuorum(a.dc, a.u); err == nil {
		t.Fatal("allowed before reaching any sibling")
	}
	if err := CheckRotationQuorum(nil, a.u); err == nil {
		t.Fatal("allowed without a device channel")
	}
	exchange(t, a, b)
	if err := CheckRotationQuorum(a.dc, a.u); err == nil {
		t.Fatal("allowed with 1 sibling of 2 reached")
	}
	exchange(t, a, c)
	if err := CheckRotationQuorum(a.dc, a.u); err != nil {
		t.Fatalf("refused with 2 siblings of 2 reached: %v", err)
	}
	if reached, total := RotationQuorum(a.dc, a.u); reached != 2 || total != 2 {
		t.Fatalf("RotationQuorum = %d/%d, want 2/2", reached, total)
	}

	_, alone := newDeviceTestFile(t, "solo")
	if err := CheckRotationQuorum(nil, alone); err != nil {
		t.Fatalf("refused without siblings: %v", err)
	}
}
