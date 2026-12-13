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
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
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

	// B's first attempt stalls and the next two find C not reachable
	// yet (a device just published over Tor or I2P): the challenge still
	// arrives, without waiting DialTimeout.
	failures := flakyDial(t, &b.dc.Dial, 2)
	start := time.Now()
	if err := b.dc.RequestConfirmation(context.Background(), cID); err != nil {
		t.Fatal(err)
	}
	if *failures != -1 {
		t.Fatal("the challenge did not go through the failed attempts")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the challenge took %v", d)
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

// flakyDial makes *dial stall its first connection until its attempt
// times out, then fail unreachable times, then connect; with short retry
// delay and attempt timeout. The returned count is -1 once a connection
// went through.
func flakyDial(t *testing.T, dial *DialFunc, unreachable int) *int {
	t.Helper()
	challengeRetryDelay, attemptTimeout = 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { challengeRetryDelay, attemptTimeout = 3*time.Second, 40*time.Second })
	next := *dial
	stalled := false
	n := unreachable
	*dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch {
		case !stalled:
			stalled = true
			<-ctx.Done()
			return nil, ctx.Err()
		case n > 0:
			n--
			return nil, errors.New("host unreachable")
		}
		n = -1
		return next(ctx, network, addr)
	}
	return &n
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
		if _, err := a.u.EmitUpdate(a.path, []byte(payload), keystore.DefaultEnvelopes); err != nil {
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
	root, _ := ka.OpenRoot("test")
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
	deliverSelfAlert(t, b.dc, up, sa)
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
	if changed, _ := c.u.ApplySelfAlerts(c.path); changed {
		t.Fatal("a sibling of another identity opened the revocation")
	}
}

// requestedBy reports whether u's own graph holds a removal request of
// target signed by u's device for the identity.
func requestedBy(u *keystore.UnlockedSlot, target keymodel.KeyID) bool {
	me, _ := u.Identity.ModelDevice()
	for _, r := range u.Identity.ModelOwnGraph().RemovalRequests(target) {
		if r.Signer == me.ID() {
			return true
		}
	}
	return false
}

// TestSelfAlertOfClosedIdentityAsksRemoval: B destroys itself while
// another identity is open, so its self-alert carries no revocation for
// the identity it shares with A: A asks to remove B's device in that
// identity, once, and pushes the news to the contacts. C, hosting
// another identity, asks nothing.
func TestSelfAlertOfClosedIdentityAsksRemoval(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	var pushed atomic.Int32
	a.dc.OnOwnGraphChanged = func() { pushed.Add(1) }
	sa, ok := b.dc.PrepareSelfAlert(keystore.SelfReasonUSB)
	if !ok {
		t.Fatal("no self-alert prepared")
	}
	sa.notice.Revocations = nil
	up := make(chan struct{})
	close(up)
	deliverSelfAlert(t, b.dc, up, sa)
	bDev, _ := b.u.Identity.ModelDevice()
	exchange(t, c, a)
	waitFor(t, "A asks to remove B", func() bool { return requestedBy(a.u, bDev.ID()) })
	if st, _ := a.u.Identity.ModelOwnGraph().State(bDev.ID(), time.Now().Unix()); st != keymodel.Contested {
		t.Fatalf("B on A's graph: %v, want contested", st)
	}
	if pushed.Load() != 1 {
		t.Fatalf("news pushed %d times, want 1", pushed.Load())
	}
	if changed, err := a.u.ApplySelfAlerts(a.path); err != nil || changed {
		t.Fatalf("second application: changed %v, err %v", changed, err)
	}
	if changed, _ := c.u.ApplySelfAlerts(c.path); changed {
		t.Fatal("a sibling of another identity asked a removal")
	}
}

// TestSelfDestroyedLineStates: the notice of a sibling that destroyed
// itself says it was removed at the contacts only where it was; a
// device still contested shows its expiry, and an identity the device
// did not host says nothing about contacts.
func TestSelfDestroyedLineStates(t *testing.T) {
	for _, withRevocation := range []bool{true, false} {
		nodes := newTestNetwork(t, 3)
		a, b, c := nodes[0], nodes[1], nodes[2]
		sameIdentity(t, a, b)
		sa, ok := b.dc.PrepareSelfAlert(keystore.SelfReasonCommand)
		if !ok {
			t.Fatal("no self-alert prepared")
		}
		if !withRevocation {
			sa.notice.Revocations = nil
		}
		up := make(chan struct{})
		close(up)
		deliverSelfAlert(t, b.dc, up, sa)
		exchange(t, c, a)
		waitFor(t, "A and C hold the self-alert", func() bool {
			return len(a.u.SelfDestroyedList()) == 1 && len(c.u.SelfDestroyedList()) == 1
		})
		bDev, _ := b.u.Identity.ModelDevice()
		waitFor(t, "A applied the self-alert", func() bool {
			st, _ := a.u.Identity.ModelOwnGraph().State(bDev.ID(), time.Now().Unix())
			return st == keymodel.Revoked || requestedBy(a.u, bDev.ID())
		})
		x := a.u.SelfDestroyedList()[0]
		name, when, reason := SiblingLabel(a.u, x.DeviceID), x.Ts.Local().Format("2006-01-02 15:04"), SelfReasonText(x.Reason)
		want := fmt.Sprintf(i18n.T("tui.self_destroyed_text"), name, when, reason)
		if !withRevocation {
			expiry := a.u.Identity.RemovalOutlookFor(bDev.ID()).Expiry.Local().Format("2006-01-02")
			want = fmt.Sprintf(i18n.T("tui.self_destroyed_text_contested"), name, when, reason, expiry)
		}
		if got := SelfDestroyedLine(a.u, x); got != want {
			t.Fatalf("revocation %v: %q, want %q", withRevocation, got, want)
		}
		y := c.u.SelfDestroyedList()[0]
		other := fmt.Sprintf(i18n.T("tui.self_destroyed_text_other"), SiblingLabel(c.u, y.DeviceID), y.Ts.Local().Format("2006-01-02 15:04"), SelfReasonText(y.Reason))
		if got := SelfDestroyedLine(c.u, y); got != other {
			t.Fatalf("other identity: %q", got)
		}
	}
}

// TestDismissCheck: "no longer in use or broken" asks the code of a
// sibling that answers now, asks the user about one heard from within
// sibling_detach_after, and asks nothing about one silent for longer or
// that is not a sibling; the code itself asks no removal.
func TestDismissCheck(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	sameIdentity(t, a, b)
	bID := ownEntry(t, b.u).DeviceID
	a.dc.DetachAfter = func() time.Duration { return 720 * time.Hour }
	a.dc.answeredMu.Lock()
	a.dc.answered = map[shared.HexKey]bool{shared.KeyOf(bID): true}
	a.dc.answeredMu.Unlock()
	if k, _ := a.dc.DismissCheck(bID); k != DismissCode {
		t.Fatalf("answering: %d", k)
	}
	a.dc.answeredMu.Lock()
	a.dc.answered[shared.KeyOf(bID)] = false
	a.dc.answeredMu.Unlock()
	if k, _ := a.dc.DismissCheck(bID); k != DismissAsk {
		t.Fatalf("silent now, heard from recently: %d", k)
	}
	a.dc.DetachAfter = func() time.Duration { return time.Nanosecond }
	if k, _ := a.dc.DismissCheck(bID); k != DismissDirect {
		t.Fatalf("silent for long: %d", k)
	}
	if k, _ := a.dc.DismissCheck(nil); k != DismissDirect {
		t.Fatalf("not a sibling: %d", k)
	}
	bDev, _ := b.u.Identity.ModelDevice()
	var target keystore.OwnDevice
	for _, d := range a.u.Identity.OwnDevices() {
		if d.ID == bDev.ID() {
			target = d
		}
	}
	item, ok := CodeCosign(target)
	if !ok || !bytes.Equal(item.Requester, bID) || item.Prompt == "" {
		t.Fatalf("code: %+v %v", item, ok)
	}
	if line, err := item.Confirm(""); err != nil || line != "" {
		t.Fatalf("confirm: %q %v", line, err)
	}
	if requestedBy(a.u, bDev.ID()) {
		t.Fatal("the code alone asked the removal")
	}
}

// TestDuressAlarmAsksNoRemoval: a duress alarm is issued by another
// sibling, not by the target: until a sibling sees the same itself, the
// alarm makes it ask no removal.
func TestDuressAlarmAsksNoRemoval(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	if err := c.u.EmitAlert(c.path, ownEntry(t, b.u).DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, c, a)
	waitFor(t, "A holds the alarm", func() bool { return len(alertsOf(a.u)) == 1 })
	bDev, _ := b.u.Identity.ModelDevice()
	if changed, err := a.u.ApplySelfAlerts(a.path); err != nil || changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if requestedBy(a.u, bDev.ID()) {
		t.Fatal("A asked to remove B on a duress alarm")
	}
}

// duressView makes a's dialer see b's decoy identity answering, and
// b's device service answering while *deviceUp.
func duressView(t *testing.T, a, b *testNode) (keystore.SiblingEntry, *bool) {
	t.Helper()
	bEntry, _ := siblingOf(a.u, ownEntry(t, b.u).DeviceID)
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoyLn.Close() })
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
	return bEntry, &deviceUp
}

// TestDuressSeenAsksRemoval: A sees B's decoy identity running with B's
// device service silent: besides the alarm, A asks to remove B's device
// in the identity they share, and pushes the news to the contacts.
func TestDuressSeenAsksRemoval(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a, b := nodes[0], nodes[1]
	sameIdentity(t, a, b)
	bEntry, deviceUp := duressView(t, a, b)
	var pushed atomic.Int32
	a.dc.OnOwnGraphChanged = func() { pushed.Add(1) }
	bDev, _ := b.u.Identity.ModelDevice()
	*deviceUp = false
	a.dc.duressProbe(context.Background(), bEntry)
	if d, _ := a.u.Devices(); !d.HasAlert(bEntry.DeviceID) {
		t.Fatal("no alarm for B")
	}
	if !requestedBy(a.u, bDev.ID()) {
		t.Fatal("A did not ask to remove B")
	}
	if pushed.Load() != 1 {
		t.Fatalf("news pushed %d times, want 1", pushed.Load())
	}
}

// TestDuressAlarmCheckedBeforeRemoval: C raises a duress alarm for B.
// A asks no removal while B's device service answers; once A sees B's
// decoy running with the device service silent, it asks the removal.
func TestDuressAlarmCheckedBeforeRemoval(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	sameIdentity(t, a, b)
	bEntry, deviceUp := duressView(t, a, b)
	bDev, _ := b.u.Identity.ModelDevice()
	if err := c.u.EmitAlert(c.path, bEntry.DeviceID); err != nil {
		t.Fatal(err)
	}
	exchange(t, c, a)
	waitFor(t, "A holds the alarm", func() bool { return len(alertsOf(a.u)) == 1 })
	d, _ := a.u.Devices()
	if got := d.DuressToCheck(); len(got) != 1 || !bytes.Equal(got[0], bEntry.DeviceID) {
		t.Fatalf("to check: %x", got)
	}
	a.dc.duressProbe(context.Background(), bEntry)
	if requestedBy(a.u, bDev.ID()) {
		t.Fatal("A asked to remove B while B's device answers")
	}
	*deviceUp = false
	a.dc.checkDuressAlarms(context.Background())
	waitFor(t, "A asks to remove B", func() bool { return requestedBy(a.u, bDev.ID()) })
	d, _ = a.u.Devices()
	if len(d.DuressToCheck()) != 0 {
		t.Fatal("B still to check")
	}
}

// TestEnvelopesShort: with more update recipients than envelopes, the
// update still reaches every one, the Console warning runs once for
// that count, and confirming one more sibling shows the warning first.
func TestEnvelopesShort(t *testing.T) {
	nodes := newTestNetwork(t, 4)
	oneIdentity(t, nodes...)
	a := nodes[0]
	if n := len(a.u.Identity.UpdateRecipients()); n != 3 {
		t.Fatalf("%d recipients, want 3", n)
	}
	if w := EnvelopesWarning(a.u.Identity, 8); w != "" {
		t.Fatalf("warning with room left: %q", w)
	}
	if w := EnvelopesWarning(a.u.Identity, 3); w == "" {
		t.Fatal("no warning before a fourth recipient over 3 envelopes")
	}
	a.dc.UpdateEnvelopes = func() int { return 2 }
	var warned []int
	a.dc.OnEnvelopesShort = func(recipients, envelopes int) { warned = append(warned, recipients, envelopes) }
	a.dc.emitUpdate([]byte("state 1"), []byte("h1"))
	a.dc.emitUpdate([]byte("state 2"), []byte("h2"))
	if len(warned) != 2 || warned[0] != 3 || warned[1] != 2 {
		t.Fatalf("warnings %v, want one for 3 recipients over 2", warned)
	}
	d, _ := a.u.Devices()
	last := d.Blobs[len(d.Blobs)-1].Blob.Content
	if n := int(last[0])<<8 | int(last[1]); n != 3 {
		t.Fatalf("envelope count %d, want 3", n)
	}
}

// TestRemovalQuestion: a removal asked by another device opens one
// question; "in use" with the target's code makes this device send the
// target the updates again and closes the question, on this device only,
// until a new request; confirming with the requester's code signs this
// device's request; "in use" about a device this one asked to remove
// withdraws the request.
func TestRemovalQuestion(t *testing.T) {
	nodes := newTestNetwork(t, 4)
	oneIdentity(t, nodes...)
	a, b, c := nodes[0].u.Identity, nodes[1].u.Identity, nodes[2].u.Identity
	cDev, _ := c.ModelDevice()
	recipient := func(k *keystore.Keystore) bool {
		for _, p := range k.UpdateRecipients() {
			if p.ID() == cDev.ID() {
				return true
			}
		}
		return false
	}
	if err := a.RequestRemoval(cDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	b.ApplyOwnNews(*a.OwnNews())
	qs := nodes[1].dc.RemovalQuestions(nil)
	if len(qs) != 1 || !qs[0].KeepOK || recipient(b) {
		t.Fatalf("questions %d, recipient %v", len(qs), recipient(b))
	}
	if _, err := qs[0].Keep.Confirm(""); err != nil {
		t.Fatal(err)
	}
	if !recipient(b) || len(nodes[1].dc.RemovalQuestions(nil)) != 0 {
		t.Fatal("kept device not a recipient again, or still asked")
	}
	if !b.UpdateRecipientsGrew() {
		t.Fatal("kept device does not get the state at once")
	}
	if recipient(a) {
		t.Fatal("keeping propagated to another device")
	}
	// A request other than the ones answered (another signer, or a newer
	// one of the same) excludes the device again.
	b.ModelKept[cDev.ID().String()] = []string{"another request"}
	if recipient(b) || len(nodes[1].dc.RemovalQuestions(nil)) != 1 {
		t.Fatal("a new request does not exclude the kept device again")
	}

	fDev, _ := nodes[3].u.Identity.ModelDevice()
	if err := b.RequestRemoval(fDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	keep, ok := nodes[1].dc.KeepCosign(ownDeviceOf(t, b, fDev.ID()))
	if !ok {
		t.Fatal("no keep")
	}
	if _, err := keep.Confirm(""); err != nil {
		t.Fatal(err)
	}
	if requestedBy(nodes[1].u, fDev.ID()) {
		t.Fatal("own request not withdrawn")
	}

	q := nodes[1].dc.RemovalQuestions(nil)[0]
	if _, err := q.Confirm.Confirm(""); err != nil {
		t.Fatal(err)
	}
	if !requestedBy(nodes[1].u, cDev.ID()) || len(nodes[1].dc.RemovalQuestions(nil)) != 0 {
		t.Fatal("confirming signed no request, or still asked")
	}
}

// ownDeviceOf returns the device id among the own devices of ks.
func ownDeviceOf(t *testing.T, ks *keystore.Keystore, id keymodel.KeyID) keystore.OwnDevice {
	t.Helper()
	for _, d := range ks.OwnDevices() {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("device %s not found", id)
	return keystore.OwnDevice{}
}

// oneIdentity makes every node host the first node's identity on a
// device of its own, each device valid in every node's graph of it.
func oneIdentity(t *testing.T, nodes ...*testNode) {
	t.Helper()
	first := nodes[0].u.Identity
	for _, nd := range nodes[1:] {
		k := nd.u.Identity
		k.AdoptIdentityKeysOf(first)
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
					a.u.Identity.EndorseDeviceRecord(b.u.Identity.OwnDeviceRecord())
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
// it from A, asks the question on C, sends A the challenge, and confirms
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
	qs := b.dc.RemovalQuestions(func() { pushed++ })
	if len(qs) != 1 || qs[0].Confirm.NetPassword {
		t.Fatalf("B's questions: %+v", qs)
	}
	item := qs[0].Confirm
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
	if pushed != 1 || len(b.dc.RemovalQuestions(nil)) != 0 {
		t.Fatalf("pushed %d, still asked %d", pushed, len(b.dc.RemovalQuestions(nil)))
	}
}
