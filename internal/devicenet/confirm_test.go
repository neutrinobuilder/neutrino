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
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestConfirmSiblingWithCode: C enters the network of A and B with A's
// endorsement alone and is to confirm on B. B sends C the challenge, C
// shows the code, and B endorses C only with that code and B's network
// password; then C is valid on B. The challenge reaches C even when C is
// not reachable at B's first attempts. A member to confirm cannot confirm
// anyone.
func TestConfirmSiblingWithCode(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	pathC, uc := newDeviceTestFile(t, "C")
	lnC, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lnC.Close() })
	addrs := map[string]string{}
	for _, nd := range []*testNode{a, b} {
		d, _ := nd.u.Devices()
		addrs[hex.EncodeToString(d.DevicePrivKey().Public().(ed25519.PublicKey))] = nd.ln.Addr().String()
	}
	dcd, _ := uc.Devices()
	addrs[hex.EncodeToString(dcd.DevicePrivKey().Public().(ed25519.PublicKey))] = lnC.Addr().String()
	var dialer net.Dialer
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		return dialer.DialContext(ctx, network, addrs[host])
	}
	for _, nd := range []*testNode{a, b} {
		nd.dc.Dial = dial
	}
	codes := make(chan [2]string, 1)
	c := &Channel{Session: uc, KsPath: pathC, Dial: dial,
		AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) },
		OnConfirmCode:  func(from, code string) { codes <- [2]string{from, code} }}
	go c.serve(lnC)

	admit(t, a.u, a.path, ownEntry(t, uc))
	listA, _, _ := a.u.SiblingSyncEntries()
	if _, err := uc.EndorseSibling(pathC, testNetPassword, listA); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	cID := dcd.DeviceID
	if st := b.u.SiblingStates()[string(cID)]; st != keystore.SiblingToConfirm {
		t.Fatalf("C on B before the confirmation: %v", st)
	}
	bd, _ := b.u.Devices()
	if err := c.RequestConfirmation(context.Background(), bd.DeviceID); err == nil {
		t.Fatal("a member to confirm sent a confirmation request")
	}

	// C not reachable yet for B's first two attempts (a device just
	// published over Tor or I2P): the challenge still arrives.
	challengeRetryDelay = 50 * time.Millisecond
	t.Cleanup(func() { challengeRetryDelay = 3 * time.Second })
	failures := 2
	b.dc.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if failures > 0 {
			failures--
			return nil, errors.New("host unreachable")
		}
		return dial(ctx, network, addr)
	}
	if err := b.dc.RequestConfirmation(context.Background(), cID); err != nil {
		t.Fatal(err)
	}
	if failures != 0 {
		t.Fatal("the challenge did not go through the failed attempts")
	}
	var got [2]string
	select {
	case got = <-codes:
	case <-time.After(5 * time.Second):
		t.Fatal("C did not show a code")
	}
	if got[0] != "B" || len(got[1]) != 8 {
		t.Fatalf("C shows %q from %q", got[1], got[0])
	}
	if err := b.dc.ConfirmSibling(cID, testNetPassword, "AAAAAAAA"); !errors.Is(err, keystore.ErrConfirmCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := b.dc.ConfirmSibling(cID, "wrong", got[1]); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("wrong network password: %v", err)
	}
	if st := b.u.SiblingStates()[string(cID)]; st != keystore.SiblingToConfirm {
		t.Fatalf("C confirmed without its code: %v", st)
	}
	if err := b.dc.ConfirmSibling(cID, testNetPassword, got[1]); err != nil {
		t.Fatal(err)
	}
	if st := b.u.SiblingStates()[string(cID)]; st != keystore.SiblingValid {
		t.Fatalf("C on B after the confirmation: %v", st)
	}
	if err := b.dc.ConfirmSibling(cID, testNetPassword, got[1]); err == nil {
		t.Fatal("the same code confirmed twice")
	}
}

// TestUpdatesFollowTheGraph: an update of the identity reaches only its
// valid devices. B, a device of A's identity, opens A's update; once A
// signs a removal request for B, A's next update is sealed without B;
// once A withdraws it, B is a recipient again and A emits its state at
// once, unchanged as it is.
func TestUpdatesFollowTheGraph(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	sameIdentity(t, a, b)
	var mu sync.Mutex
	var applied []string
	for _, nd := range nodes {
		nd.dc.UpdateState = func() ([]byte, bool) { return []byte("state"), true }
	}
	b.dc.ApplyUpdates = func(ups []keystore.Update) {
		mu.Lock()
		for _, up := range ups {
			applied = append(applied, string(up.Payload))
		}
		mu.Unlock()
	}
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), applied...)
	}
	send := func(payload string) {
		t.Helper()
		if _, err := a.u.EmitUpdate(a.path, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		exchange(t, a, b)
		waitFor(t, "B tried the update", func() bool { return blobsTried(b.u) })
	}
	send("first")
	if g := got(); len(g) != 1 || g[0] != "first" {
		t.Fatalf("B applied %q", g)
	}

	ka := a.u.Identity
	root, _ := ka.ModelRoot()
	me, _ := ka.ModelDevice()
	bDev, _ := b.u.Identity.ModelDevice()
	if err := ka.ModelGraph.AddRemoval(keymodel.NewRemovalRequest(root.ID(), bDev.ID(), keymodel.Seized, me, time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	if len(ka.UpdateRecipients()) != 0 {
		t.Fatal("a device with a removal request is still a recipient")
	}
	send("second")
	if g := got(); len(g) != 1 {
		t.Fatalf("B opened an update sealed after its removal request: %q", g)
	}

	if err := ka.ModelGraph.AddWithdrawal(keymodel.NewWithdrawal(root.ID(), bDev.ID(), me, time.Now().Unix()+1)); err != nil {
		t.Fatal(err)
	}
	if !ka.UpdateRecipientsGrew() {
		t.Fatal("B readmitted but not reported as a new recipient")
	}
	before := blobsOf(a.u)
	a.dc.checkUpdate()
	if blobsOf(a.u) != before+1 {
		t.Fatal("no update emitted at B's readmission")
	}
	exchange(t, a, b)
	waitFor(t, "B tried the update", func() bool { return blobsTried(b.u) })
	if g := got(); len(g) != 2 || g[1] != "state" {
		t.Fatalf("B after its readmission applied %q", g)
	}
}

// TestSyncFromMemberToConfirm: the device_sync of a sibling still to
// confirm in the network brings its network entries only: its contacts
// are not taken until a member confirms it.
func TestSyncFromMemberToConfirm(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a := nodes[0]
	pathC, uc := newDeviceTestFile(t, "C")
	admit(t, a.u, a.path, ownEntry(t, uc))
	listA, _, _ := a.u.SiblingSyncEntries()
	if _, err := uc.EndorseSibling(pathC, testNetPassword, listA); err != nil {
		t.Fatal(err)
	}
	stranger, _ := keystore.New("dave")
	decoded, err := keymodel.DecodeCard(stranger.CardOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	dc, err := keystore.ContactFromCard("dave", "", decoded, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	uc.Identity.AddContact(dc)
	data, err := DeviceSyncData(uc)
	if err != nil {
		t.Fatal(err)
	}
	cID := ownEntry(t, uc).DeviceID
	if st := a.u.SiblingStates()[string(cID)]; st != keystore.SiblingToConfirm {
		t.Fatalf("C on A: %v", st)
	}
	if _, _, err := MergeSyncData(a.u, a.path, config.Default(), data, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.u.Identity.GetContactByPub(stranger.IdentityPubKey()); ok {
		t.Fatal("A took a contact from a sibling to confirm")
	}
}

// TestSelfAlertRevokesInIdentityGraph: B, a device of A's identity,
// destroys itself; its self-alert carries its revocation sealed to A's
// device for the identity: A holds B revoked in the identity's graph and
// asks for the news to reach the contacts at once. A third sibling C,
// hosting another identity, relays the alert but opens nothing.
func TestSelfAlertRevokesInIdentityGraph(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	var pushed atomic.Int32
	a.dc.OnOwnGraphChanged = func() { pushed.Add(1) }
	sa, ok := b.dc.PrepareSelfAlert(keystore.SelfReasonCommand)
	if !ok {
		t.Fatal("no self-alert prepared")
	}
	up := make(chan struct{})
	close(up)
	b.dc.DeliverSelfAlert(context.Background(), up, 10*time.Second, sa)
	bDev, _ := b.u.Identity.ModelDevice()
	// The delivery ends once one sibling has the alert: A may get it from
	// C's relay.
	exchange(t, c, a)
	waitFor(t, "B revoked on A's graph", func() bool {
		st, _ := a.u.Identity.ModelOwnGraph().State(bDev.ID(), time.Now().Unix())
		return st == keymodel.Revoked
	})
	if pushed.Load() != 1 {
		t.Fatalf("news pushed %d times, want 1", pushed.Load())
	}
	if changed, _ := c.u.OpenAlertRevocations(c.path); changed {
		t.Fatal("a sibling of another identity opened the revocation")
	}
}

// oneIdentity makes every node host the first node's identity on a
// device of its own, each device valid in every node's graph of it.
func oneIdentity(t *testing.T, nodes ...*testNode) {
	t.Helper()
	first := nodes[0].u.Identity
	for _, nd := range nodes[1:] {
		k := nd.u.Identity
		k.IdentityKey = append([]byte(nil), first.IdentityKey...)
		k.MLKEMKey = append([]byte(nil), first.MLKEMKey...)
		k.MLDSAKey = append([]byte(nil), first.MLDSAKey...)
		k.ModelRootSeed = append([]byte(nil), first.ModelRootSeed...)
		k.ModelGraph = nil
		if _, err := k.EnsureModel(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for round := 0; round < 3; round++ {
		for _, a := range nodes {
			for _, b := range nodes {
				if a != b {
					a.u.Identity.AppendKnownDevice(b.u.Identity.OwnDeviceRecord())
					a.u.Identity.AdmitSiblingDevice(b.u.Identity.OwnDeviceRecord())
				}
			}
		}
	}
	for _, nd := range nodes {
		if err := nd.u.SaveSlot(nd.path); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCosignRemovalWithRequesterCode: A asks to remove C; B, learning
// it from A, lists it to confirm, sends A the challenge, and confirms
// only with the code shown on A: a wrong code confirms nothing, the
// right one makes C revoked with the threshold of two.
func TestCosignRemovalWithRequesterCode(t *testing.T) {
	nodes := settledNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	oneIdentity(t, a, b, c)
	codes := make(chan string, 1)
	a.dc.OnConfirmCode = func(_, code string) { codes <- code }

	cDev, _ := c.u.Identity.ModelDevice()
	if err := a.u.Identity.RequestRemoval(cDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	b.u.Identity.ApplyOwnNews(*a.u.Identity.OwnNews())
	pushed := 0
	items := b.dc.PendingCosigns(func() { pushed++ })
	if len(items) != 1 || items[0].NetPassword {
		t.Fatalf("B's requests to confirm: %+v", items)
	}
	item := items[0]
	if err := b.dc.RequestRequesterCode(context.Background(), item.Requester); err != nil {
		t.Fatal(err)
	}
	var code string
	select {
	case code = <-codes:
	case <-time.After(5 * time.Second):
		t.Fatal("A never showed the code")
	}
	if err := b.u.CheckRequesterCode(item.Requester, "WRONGCOD"); !errors.Is(err, keystore.ErrConfirmCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := b.u.CheckRequesterCode(item.Requester, code); err != nil {
		t.Fatal(err)
	}
	if _, err := item.Confirm(""); err != nil {
		t.Fatal(err)
	}
	if st, _ := b.u.Identity.ModelOwnGraph().State(cDev.ID(), time.Now().Unix()); st != keymodel.Revoked {
		t.Fatalf("C on B after the confirmation: %v", st)
	}
	if pushed != 1 || len(b.dc.PendingCosigns(nil)) != 0 {
		t.Fatalf("pushed %d, still to confirm %d", pushed, len(b.dc.PendingCosigns(nil)))
	}
}
