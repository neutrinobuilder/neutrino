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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/keymodel"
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
		if _, err := u.EndorseSibling(path, testNetPassword, []keystore.SiblingEntry{e}); err != nil {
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
		addrs[hex.EncodeToString(d.DevicePrivKey().Public().(ed25519.PublicKey))] = ln.Addr().String()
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
			ServiceAddress: func(pub ed25519.PublicKey, _ []byte) string { return hex.EncodeToString(pub) },
		}
		go nd.dc.serve(nd.ln)
	}
	return nodes
}

// settledNetwork is newTestNetwork with every member valid on every
// node: the heartbeat rounds carry each node's endorsements to the
// others until each member has the threshold it entered with.
func settledNetwork(t *testing.T, n int) []*testNode {
	t.Helper()
	nodes := newTestNetwork(t, n)
	for round := 0; round < 3; round++ {
		for _, nd := range nodes {
			var peers []*testNode
			for _, p := range nodes {
				if p != nd {
					peers = append(peers, p)
				}
			}
			exchange(t, nd, peers...)
		}
	}
	for i, nd := range nodes {
		for id, st := range nd.u.SiblingStates() {
			if st != keystore.SiblingValid {
				t.Fatalf("node %d holds %x as %v", i, id, st)
			}
		}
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
	sameIdentity(t, a, b)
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
	sameIdentity(t, a, b)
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

// TestRemoteNukeOverDeviceChannel: A asks the remote wipe of B, which
// alone does not reach the network threshold: no command is queued. C
// receives the alert and confirms it: the order holds, C delivers the
// command to B, which runs its nuke, and C gets the acknowledgement.
func TestRemoteNukeOverDeviceChannel(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	acked := make(chan string, 1)
	c.dc.OnNukeAck = func(label string) { acked <- label }

	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, "wrong", bd.DeviceID); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("IssueRemoteNuke with a wrong password: %v", err)
	}
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.u.PendingRemoteNuke(bd.DeviceID); ok {
		t.Fatal("command queued with the requester's signature alone")
	}
	exchange(t, a, b, c)
	select {
	case <-nuked:
		t.Fatal("the target ran a nuke not confirmed by the threshold")
	case <-time.After(300 * time.Millisecond):
	}
	orders := c.u.PendingNetOrders()
	if len(orders) != 1 || orders[0].Kind != keystore.NetActionRemoteNuke || orders[0].Signers != 1 || orders[0].Threshold != 2 {
		t.Fatalf("C's orders to confirm: %+v", orders)
	}
	if complete, err := c.dc.CosignNetOrder(keystore.NetActionRemoteNuke, a.u.Identity.DeviceID, bd.DeviceID, testNetPassword); err != nil || !complete {
		t.Fatalf("C's confirmation: complete=%v err=%v", complete, err)
	}
	exchange(t, c, b)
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
	if _, ok := c.u.PendingRemoteNuke(bd.DeviceID); ok {
		t.Fatal("command still pending after the acknowledgement")
	}
}

// TestRemoteNukeRelayedBySibling: C confirms A's remote wipe of B; A
// receives the confirmation inside the alert, holds the complete order
// and delivers it to B, which trusts the signatures whoever delivers
// them.
func TestRemoteNukeRelayedBySibling(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, c)
	if _, err := c.dc.CosignNetOrder(keystore.NetActionRemoteNuke, a.u.Identity.DeviceID, bd.DeviceID, testNetPassword); err != nil {
		t.Fatal(err)
	}
	exchange(t, c, a)
	if _, ok := a.u.PendingRemoteNuke(bd.DeviceID); !ok {
		t.Fatal("A did not take the confirmed command from the alert")
	}
	exchange(t, a, b)
	select {
	case <-nuked:
	case <-time.After(5 * time.Second):
		t.Fatal("the target never ran the command relayed by A")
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
	sa, ok := b.dc.PrepareSelfAlert(keystore.SelfReasonCommand)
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

// TestRemoteNukeFromStrangerIgnored: devices missing from B's sibling
// list cannot make B run its nuke, even confirming each other's order.
func TestRemoteNukeFromStrangerIgnored(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	pathS, stranger := newDeviceTestFile(t, "S")
	pathT, stranger2 := newDeviceTestFile(t, "T")
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }

	// The strangers know B and each other and queue a confirmed command
	// for it; B knows neither.
	entryB := ownEntry(t, b.u)
	admit(t, stranger, pathS, ownEntry(t, stranger2), entryB)
	admit(t, stranger2, pathT, ownEntry(t, stranger))
	listS, _, _ := stranger.SiblingSyncEntries()
	admit(t, stranger2, pathT, listS...)
	if err := stranger.IssueRemoteNuke(pathS, testNetPassword, entryB.DeviceID); err != nil {
		t.Fatal(err)
	}
	d, _ := stranger.Devices()
	alert := d.Alerts[0].Notices
	if _, _, err := stranger2.ReceiveAlert(pathT, alert, d.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := stranger2.CosignNetOrder(pathT, testNetPassword, keystore.NetActionRemoteNuke, d.DeviceID, entryB.DeviceID); err != nil {
		t.Fatal(err)
	}
	d2, _ := stranger2.Devices()
	if _, _, err := stranger.ReceiveAlert(pathS, d2.Alerts[0].Notices, d2.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, ok := stranger.PendingRemoteNuke(entryB.DeviceID); !ok {
		t.Fatal("the strangers' command is not complete for them")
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

// TestDetachSibling: A asks to detach C, which alone does not reach the
// network threshold: C stays. B receives the order and confirms it: C
// leaves on B, B reports it, and the order back to A makes C leave there
// too; both drop C from their list and KnownDevices; C's own sibling
// list never adds it back, and C can no longer connect.
func TestDetachSibling(t *testing.T) {
	nodes := settledNetwork(t, 3)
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

	if err := a.dc.DetachSibling(cRec.DeviceID, "wrong"); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("detach with a wrong password: %v", err)
	}
	if err := a.dc.DetachSibling(cRec.DeviceID, testNetPassword); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	if _, ok := siblingOf(b.u, cRec.DeviceID); !ok {
		t.Fatal("C left on a detach asked by A alone")
	}
	if complete, err := b.dc.CosignNetOrder(keystore.NetActionDetach, a.u.Identity.DeviceID, cRec.DeviceID, testNetPassword); err != nil || !complete {
		t.Fatalf("B's confirmation: complete=%v err=%v", complete, err)
	}
	exchange(t, b, a)
	for i, nd := range []*testNode{a, b} {
		if _, ok := siblingOf(nd.u, cRec.DeviceID); ok {
			t.Fatalf("device %d still lists C", i)
		}
		if len(nd.u.Identity.KnownDevicesSnapshot()) != 0 {
			t.Fatalf("device %d still has C among its known devices", i)
		}
	}
	if len(detachedOnB) != 1 || detachedOnB[0] != "C" {
		t.Fatalf("onDetached on B = %v, want [C]", detachedOnB)
	}

	if _, err := b.u.EndorseSibling(b.path, testNetPassword, []keystore.SiblingEntry{ownEntry(t, c.u)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := siblingOf(b.u, cRec.DeviceID); ok {
		t.Fatal("C was added back from its own entry")
	}
	if err := b.u.DetachSibling(b.path, testNetPassword, cRec.DeviceID); err == nil {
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
		case hex.EncodeToString(bEntry.Device.Sign.Ed):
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
// the same backup enters too, to confirm: the network of A and B needs
// two endorsements, the invitation gives one.
func TestBackupBirthIntroduces(t *testing.T) {
	nodes := newTestNetwork(t, 1)
	a := nodes[0]
	ad, _ := a.u.Devices()
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invite, err := a.u.NewInvite(testNetPassword)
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
	if err := ks.OpenBackupInvite(testNetPassword); err != nil {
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

	if _, _, err := a.u.MergeSiblings(a.path, []keystore.SiblingEntry{ownEntry(t, ub)}); err != nil {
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
	if err := ks2.OpenBackupInvite(testNetPassword); err != nil {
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
	if _, _, err := a.u.MergeSiblings(a.path, []keystore.SiblingEntry{ownEntry(t, uc)}); err != nil {
		t.Fatal(err)
	}
	if st := a.u.SiblingStates()[string(cd.DeviceID)]; st != keystore.SiblingToConfirm {
		t.Fatalf("second device born from the same backup: %v, want to confirm", st)
	}
}

// TestRemoteNukeInHeartbeatReply: A holds a remote_nuke for B confirmed
// by C; B contacts A, receives the command in A's heartbeat reply,
// confirms it and runs the nuke; A drops the command and reports the
// confirmation.
func TestRemoteNukeInHeartbeatReply(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	nuked := make(chan struct{}, 1)
	b.dc.OnNuke = func() { nuked <- struct{}{} }
	acked := make(chan string, 1)
	a.dc.OnNukeAck = func(label string) { acked <- label }

	bd, _ := b.u.Devices()
	if err := a.u.IssueRemoteNuke(a.path, testNetPassword, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, c)
	if _, err := c.u.CosignNetOrder(c.path, testNetPassword, keystore.NetActionRemoteNuke, a.u.Identity.DeviceID, bd.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, c, a)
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
}

// TestDeliverSelfAlertStopsPeriodicWork: the moment the self-alert
// delivery starts, the periodic work of the channel (heartbeats,
// identity updates) is stopped and incoming identity updates are
// dropped, while the channel stays up for the self-alert.
func TestDeliverSelfAlertStopsPeriodicWork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dc := &Channel{cancel: cancel}
	up := make(chan struct{})
	close(up)
	done := make(chan struct{})
	go func() {
		dc.DeliverSelfAlert(context.Background(), up, 2*time.Second, SelfAlert{})
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("periodic work still running after the self-alert delivery started")
	}
	if !dc.withdrawing.Load() {
		t.Fatal("incoming identity updates still accepted")
	}
	<-done
}

// TestPrepareSelfAlertStopsPeriodicWork: a self-destruction trigger
// stops the channel's periodic work as soon as it prepares the
// self-alert, even without siblings to deliver it to.
func TestPrepareSelfAlertStopsPeriodicWork(t *testing.T) {
	nodes := newTestNetwork(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodes[0].dc.cancel = cancel
	nodes[0].dc.PrepareSelfAlert(keystore.SelfReasonCommand)
	if ctx.Err() == nil || !nodes[0].dc.withdrawing.Load() {
		t.Fatal("periodic work still running after the trigger prepared the self-alert")
	}
}

// TestSilentSiblingComesBack: a sibling silent for longer than
// sibling_detach_after is marked silent on A, reported by name, and
// stays in the network with its keys, nothing revoked; nobody waits for
// it. With its next heartbeat it is back on its own, reported, and A
// sends it its state at once. A silent sibling with an open alert on it
// does not come back by itself.
func TestSilentSiblingComesBack(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, c := nodes[0], nodes[1]
	cRec := keystore.DeviceRecord{DeviceID: c.u.Identity.DeviceID, DevicePub: c.u.Identity.DevicePub, Label: "C"}
	a.u.Identity.AppendKnownDevice(cRec)
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	var silent, back []string
	a.dc.OnSilent = func(label string, _ time.Time) { silent = append(silent, label) }
	a.dc.OnBack = func(label string) { back = append(back, label) }
	a.dc.DetachAfter = func() time.Duration { return 0 }

	a.dc.reportStale()
	a.dc.reportStale()
	if len(silent) != 1 || silent[0] == "" {
		t.Fatalf("OnSilent = %v, want C once", silent)
	}
	s, ok := siblingOf(a.u, cRec.DeviceID)
	if !ok || !s.Silent {
		t.Fatal("C left A's network or is not marked silent")
	}
	if len(a.u.Identity.KnownDevicesSnapshot()) != 1 {
		t.Fatal("the silence revoked C's device key")
	}

	hb, ok, err := c.u.Heartbeat()
	if err != nil || !ok {
		t.Fatalf("Heartbeat: %v", err)
	}
	_, came, err := a.u.ReceiveHeartbeat(a.path, hb)
	if err != nil || !came {
		t.Fatalf("C not back with its heartbeat: %v", err)
	}
	a.dc.SiblingBack(cRec.DeviceID)
	if s, _ := siblingOf(a.u, cRec.DeviceID); s.Silent {
		t.Fatal("C still silent")
	}
	if len(back) != 1 || !a.dc.forceUpdate.Load() {
		t.Fatalf("OnBack = %v, forced update = %v", back, a.dc.forceUpdate.Load())
	}
}

// TestHeartbeatFromSiblingWithPendingWakes: a heartbeat from a sibling
// that still has identity updates to receive from this device starts a
// round at once; without anything pending it does not.
func TestHeartbeatFromSiblingWithPendingWakes(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	kicked := func() bool {
		select {
		case <-a.dc.kickCh():
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	exchange(t, b, a)
	if kicked() {
		t.Fatal("round started with nothing pending for B")
	}
	if emitted, err := a.u.EmitUpdate(a.path, []byte("state")); err != nil || !emitted {
		t.Fatalf("EmitUpdate: %v %v", emitted, err)
	}
	exchange(t, b, a)
	if !kicked() {
		t.Fatal("no round started for B's pending update")
	}
}

// TestUpdateEmittedRightAfterSave: a write of the identity's slot
// emits the changed state within updateGather, not at the next check;
// an unchanged state is emitted again once half of the expiry passed.
func TestUpdateEmittedRightAfterSave(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a := nodes[0]
	var mu sync.Mutex
	state := []byte("state 1")
	a.dc.UpdateState = func() ([]byte, bool) {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), state...), true
	}
	expiry := time.Hour
	a.dc.UpdateExpiry = func() time.Duration { return expiry }
	a.u.SetOnSaved(a.dc.Saved)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.dc.runUpdates(ctx)

	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	deadline := updateGather + 2*time.Second
	waitForWithin(t, "first state emitted", deadline, func() bool { return blobsOf(a.u) == 1 })

	mu.Lock()
	state = []byte("state 2")
	mu.Unlock()
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	waitForWithin(t, "changed state emitted", deadline, func() bool { return blobsOf(a.u) == 2 })

	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(deadline)
	if n := blobsOf(a.u); n != 2 {
		t.Fatalf("unchanged state emitted again: %d blobs", n)
	}

	a.u.Identity.SetUpdateEmittedAt(time.Now().Add(-expiry))
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	waitForWithin(t, "state emitted again past half the expiry", deadline, func() bool { return blobsOf(a.u) == 3 })
}

func waitForWithin(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

// TestBackupBirthIntroducesToEveryHost: B is restored from A's backup
// while D, another sibling of A, hosts the identity too: B has both A
// and D to Introduce itself to, so it can enter the network with A
// offline; a sibling not hosting the identity is not among them.
func TestBackupBirthIntroducesToEveryHost(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, d, e := nodes[0], nodes[1], nodes[2]
	ad, _ := a.u.Devices()
	dd, _ := d.u.Devices()
	a.u.Identity.AppendKnownDevice(keystore.DeviceRecord{DeviceID: dd.DeviceID, DevicePub: d.u.Identity.DevicePub, Label: "D"})
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invite, err := a.u.NewInvite(testNetPassword)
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
	if err := ks.OpenBackupInvite(testNetPassword); err != nil {
		t.Fatal(err)
	}
	duress, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	ub, err := keystore.CreateFile(filepath.Join(t.TempDir(), "keystore"), "pf", "real-secret", "duress-secret", "net-secret", ks, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	bd, _ := ub.Devices()
	ed, _ := e.u.Devices()
	if len(bd.Introduce) != 2 || !containsID(bd.Introduce, ad.DeviceID) || !containsID(bd.Introduce, dd.DeviceID) || containsID(bd.Introduce, ed.DeviceID) {
		t.Fatalf("B's introductions = %x, want A and D", bd.Introduce)
	}
}

// sameIdentity makes b host a's identity on a device of its own: same
// root, b's own device key for it, each knowing the other as a device of
// the identity and endorsing it in the identity's graph, as two valid
// siblings do, delivery keys included.
func sameIdentity(t *testing.T, a, b *testNode) {
	t.Helper()
	ka, kb := a.u.Identity, b.u.Identity
	kb.IdentityKey = append([]byte(nil), ka.IdentityKey...)
	kb.MLKEMKey = append([]byte(nil), ka.MLKEMKey...)
	kb.MLDSAKey = append([]byte(nil), ka.MLDSAKey...)
	kb.ModelRootSeed = append([]byte(nil), ka.ModelRootSeed...)
	kb.ModelGraph = nil
	if _, err := kb.EnsureModel(time.Now()); err != nil {
		t.Fatal(err)
	}
	ka.AppendKnownDevice(kb.OwnDeviceRecord())
	kb.AppendKnownDevice(ka.OwnDeviceRecord())
	kb.AdmitSiblingDevice(ka.OwnDeviceRecord())
	ka.AdmitSiblingDevice(kb.OwnDeviceRecord())
	kb.AdmitSiblingDevice(ka.OwnDeviceRecord())
	for _, nd := range []*testNode{a, b} {
		nd := nd
		nd.dc.UpdateState = func() ([]byte, bool) {
			data, err := IdentityUpdateData(nd.u)
			return data, err == nil
		}
		nd.dc.AdoptRoot = func(r keystore.RootRotation) error {
			if err := nd.u.Identity.AdoptRootRotation(r); err != nil {
				return err
			}
			return nd.u.SaveSlot(nd.path)
		}
		if err := nd.u.SaveSlot(nd.path); err != nil {
			t.Fatal(err)
		}
	}
}

// startSubstitution makes a replace its identity's root, with inUse,
// devices hosting the same identity, certified by the new root.
func startSubstitution(t *testing.T, a *testNode, inUse ...*testNode) {
	t.Helper()
	var ids []keymodel.KeyID
	for _, nd := range inUse {
		dev, err := nd.u.Identity.ModelDevice()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, dev.ID())
	}
	seed, _, err := keystore.NewRootWords()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.u.Identity.StartRootSubstitution(seed, ids); err != nil {
		t.Fatal(err)
	}
}

// TestRootRotationReachesSibling: A replaces the root; B, another device
// hosting the identity, receives it in a rotation blob encrypted to its
// delivery key, adopts it and confirms with its next update, which A
// opens under the new root: A's rotation has no device left pending.
// C, a sibling hosting another identity, relays but adopts nothing.
func TestRootRotationReachesSibling(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	cRoot := append([]byte(nil), c.u.Identity.IdentityKey...)

	startSubstitution(t, a, b)
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	newRoot := append([]byte(nil), a.u.Identity.IdentityKey...)
	a.dc.checkUpdate()
	if _, pending := a.u.Identity.RootRotationPendingSnapshot(); len(pending) != 1 {
		t.Fatalf("A's pending devices = %d, want B", len(pending))
	}

	exchange(t, a, c)
	exchange(t, c, b)
	waitFor(t, "B adopted the new root", func() bool { return bytes.Equal(b.u.Identity.IdentityKey, newRoot) })
	if !bytes.Equal(c.u.Identity.IdentityKey, cRoot) {
		t.Fatal("C changed its root")
	}

	exchange(t, b, a)
	waitFor(t, "A recorded B on the new root", func() bool {
		_, pending := a.u.Identity.RootRotationPendingSnapshot()
		return len(pending) == 0
	})
	if contacts, _ := a.u.Identity.RootRotationPendingSnapshot(); len(contacts) == 0 && a.u.Identity.OldIdentityPrivKeyForRotation() != nil {
		t.Fatal("A kept the old root with nothing pending")
	}
}

// TestRootRotationNotReadableWithOldRoot: a rotation blob does not open
// for whoever holds only the old root: a device hosting the identity
// without B's delivery key (D, a copy of B with another delivery key)
// adopts nothing.
func TestRootRotationNotReadableWithOldRoot(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, d := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	d.u.Identity.IdentityKey = append([]byte(nil), a.u.Identity.IdentityKey...)
	d.u.Identity.MLDSAKey = append([]byte(nil), a.u.Identity.MLDSAKey...)
	oldRoot := append([]byte(nil), d.u.Identity.IdentityKey...)
	d.dc.AdoptRoot = func(r keystore.RootRotation) error {
		t.Error("D adopted a rotation addressed to B")
		return nil
	}

	startSubstitution(t, a, b)
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	a.dc.checkUpdate()
	exchange(t, a, d)
	d.dc.tryUpdates()
	if !bytes.Equal(d.u.Identity.IdentityKey, oldRoot) {
		t.Fatal("D changed its root")
	}
}

// TestRootRotationDropsDeviceOutsideNetwork: a device hosting the
// identity outside the sibling network leaves the rotation's pending
// devices instead of blocking it forever.
func TestRootRotationDropsDeviceOutsideNetwork(t *testing.T) {
	nodes := newTestNetwork(t, 1)
	a := nodes[0]
	a.u.Identity.AppendKnownDevice(keystore.DeviceRecord{DeviceID: []byte("outside-device-1"), DevicePub: bytes.Repeat([]byte{9}, 32)})
	a.dc.UpdateState = func() ([]byte, bool) { return []byte("state"), true }
	startSubstitution(t, a)
	if err := a.u.SaveSlot(a.path); err != nil {
		t.Fatal(err)
	}
	a.dc.checkUpdate()
	if _, pending := a.u.Identity.RootRotationPendingSnapshot(); len(pending) != 0 {
		t.Fatalf("pending devices = %x, want none", pending)
	}
}

// TestPrepareSelfAlertRefusesSiblings: from the trigger on, the device
// answers no sibling: B's heartbeat to A fails and A's latest sign of
// life on B does not move, while A can still deliver its self-alert.
func TestPrepareSelfAlertRefusesSiblings(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	ad, _ := a.u.Devices()
	exchange(t, b, a)
	before, _ := siblingOf(b.u, ad.DeviceID)
	sa, ok := a.dc.PrepareSelfAlert(keystore.SelfReasonCommand)
	if !ok {
		t.Fatal("no self-alert prepared")
	}
	self, _ := b.dc.self()
	if _, err := b.dc.exchangeWith(context.Background(), self, ownEntry(t, a.u), []byte(`{"type":"heartbeat"}`)); err == nil {
		t.Fatal("A answered B after the trigger")
	}
	after, _ := siblingOf(b.u, ad.DeviceID)
	if !after.LastSeen.Equal(before.LastSeen) {
		t.Fatal("B saw A alive after the trigger")
	}
	up := make(chan struct{})
	close(up)
	a.dc.DeliverSelfAlert(context.Background(), up, 10*time.Second, sa)
	if len(alertsOf(b.u)) != 1 {
		t.Fatal("B did not receive A's self-alert")
	}
}

// TestInviteAnnounced: the invitation of a backup made on A reaches B
// with A's next delivery round, signed by A's network key, and B notes
// when it arrived.
func TestInviteAnnounced(t *testing.T) {
	nodes := settledNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	invite, err := a.u.NewInvite(testNetPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.u.AnnounceInvite(a.path, invite); err != nil {
		t.Fatal(err)
	}
	self, _ := a.dc.self()
	before := time.Now().Add(-time.Second)
	a.dc.deliverNet(context.Background(), self, ownEntry(t, b.u))
	bd, _ := b.u.Devices()
	if len(bd.Invites) != 1 || bd.Invites[0].At.Before(before) || bd.Invites[0].Cert.Key.ID() != invite.Cert.Key.ID() {
		t.Fatalf("B's invitations: %+v", bd.Invites)
	}
	if out := a.u.DeliveriesFor(ownEntry(t, b.u).DeviceID); len(out) != 0 {
		t.Fatalf("announcement still queued after B's ack: %+v", out)
	}
}

// TestSelfAlertCarriesReason: B records the reason and time of A's
// self-destruction from its signed self-alert.
func TestSelfAlertCarriesReason(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	sa, ok := a.dc.PrepareSelfAlert(keystore.SelfReasonUSB)
	if !ok {
		t.Fatal("no self-alert prepared")
	}
	up := make(chan struct{})
	close(up)
	a.dc.DeliverSelfAlert(context.Background(), up, 10*time.Second, sa)
	list := b.u.SelfDestroyedList()
	ad, _ := a.u.Devices()
	if len(list) != 1 || !bytes.Equal(list[0].DeviceID, ad.DeviceID) || list[0].Reason != keystore.SelfReasonUSB {
		t.Fatalf("B's self-destroyed list: %+v", list)
	}
	if !strings.Contains(SelfDestroyedLine(b.u, list[0]), "USB") {
		t.Fatalf("notice without the reason: %q", SelfDestroyedLine(b.u, list[0]))
	}
}

// TestSilentSiblingReturnAsked: a sibling back after a silence is a
// question until it is answered.
func TestSilentSiblingReturnAsked(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, c := nodes[0], nodes[1]
	a.dc.DetachAfter = func() time.Duration { return 0 }
	a.dc.reportStale()
	hb, ok, err := c.u.Heartbeat()
	if err != nil || !ok {
		t.Fatalf("Heartbeat: %v", err)
	}
	if _, came, err := a.u.ReceiveHeartbeat(a.path, hb); err != nil || !came {
		t.Fatalf("C not back: %v", err)
	}
	asks := a.u.ReturnedAsks()
	cd, _ := c.u.Devices()
	if len(asks) != 1 || !bytes.Equal(asks[0].DeviceID, cd.DeviceID) {
		t.Fatalf("returned asks: %+v", asks)
	}
	if err := a.u.ReturnedDone(a.path, cd.DeviceID); err != nil {
		t.Fatal(err)
	}
	if len(a.u.ReturnedAsks()) != 0 {
		t.Fatal("question still open after the answer")
	}
}
