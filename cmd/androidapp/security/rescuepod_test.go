package security

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/keystore"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// flakyTransport refuses its first refuse dials, then dials target.
type flakyTransport struct {
	alwaysDialTransport
	refuse int32
	dials  atomic.Int32
}

func (f *flakyTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.dials.Add(1) <= f.refuse {
		return nil, errors.New("unreachable")
	}
	return f.alwaysDialTransport.DialContext(ctx, network, addr)
}

// TestRescuePodDeliversAfterRetry: the revocation toward a contact
// unreachable at first reaches it on a later attempt, and the contact
// holds this device revoked.
func TestRescuePodDeliversAfterRetry(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.Config.RevokeRetryLimit = "30s"

	snap := RescuePodSnapshot(st)
	if len(snap.Targets) != 1 || snap.RetryLimit != 30*time.Second {
		t.Fatalf("snapshot: %d targets, limit %v", len(snap.Targets), snap.RetryLimit)
	}

	received := make(chan shared.KnockPayload, 4)
	tr := &flakyTransport{alwaysDialTransport: alwaysDialTransport{target: decryptingKnockListener(t, bob, received)}, refuse: 1}
	st.Transport = tr

	if n := runRescuePod(st, snap); n != 1 {
		t.Fatalf("reached %d contacts, want 1", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if bob.ContactDeviceCounts(st.KS.IdentityPubKey()).Revoked == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bob never applied the revocation")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if tr.dials.Load() != 2 {
		t.Errorf("%d dials, want 2", tr.dials.Load())
	}
}

// TestRescuePodNoNetworkStopsAtLimit: not connected and with no network
// of its own, the pod gives up at its limit.
func TestRescuePodNoNetworkStopsAtLimit(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.Transport = nil
	saved := startPodNode
	t.Cleanup(func() { startPodNode = saved })
	startPodNode = func(context.Context, transport.Kind, transport.StartConfig) (transport.Transport, error) {
		return nil, errors.New("no tor")
	}
	snap := RescuePodSnapshot(st)
	snap.RetryLimit = 100 * time.Millisecond
	if n := runRescuePod(st, snap); n != 0 {
		t.Errorf("reached %d contacts without a network", n)
	}
}

// closeCountTransport counts its Close calls.
type closeCountTransport struct {
	alwaysDialTransport
	closed atomic.Int32
}

func (c *closeCountTransport) Close() error {
	c.closed.Add(1)
	return nil
}

// TestRescuePodStartsOwnNetwork: while the app is not connected the pod
// starts a network of its own, on the saved transport, delivers the
// revocation through it and stops it at the end.
func TestRescuePodStartsOwnNetwork(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.Transport = nil
	st.Config.Net = "i2p"
	st.Config.RevokeRetryLimit = "30s"

	received := make(chan shared.KnockPayload, 4)
	own := &closeCountTransport{alwaysDialTransport: alwaysDialTransport{target: decryptingKnockListener(t, bob, received)}}
	var kinds []transport.Kind
	saved := startPodNode
	t.Cleanup(func() { startPodNode = saved })
	startPodNode = func(_ context.Context, kind transport.Kind, _ transport.StartConfig) (transport.Transport, error) {
		kinds = append(kinds, kind)
		return own, nil
	}

	if n := runRescuePod(st, RescuePodSnapshot(st)); n != 1 {
		t.Fatalf("reached %d contacts, want 1", n)
	}
	if len(kinds) != 1 || kinds[0] != transport.KindI2P {
		t.Fatalf("own network started %v, want once on i2p", kinds)
	}
	if own.closed.Load() != 1 {
		t.Fatalf("own network closed %d times, want 1", own.closed.Load())
	}
}

// TestRescuePodSnapshotWithSiblingHost: a sibling device hosting the
// identity does not keep the pod from revoking this device.
func TestRescuePodSnapshotWithSiblingHost(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.KS.AppendKnownDevice(keystore.DeviceRecord{DeviceID: []byte("sibling-id"), DevicePub: bytes.Repeat([]byte{7}, 32)})
	if snap := RescuePodSnapshot(st); len(snap.Targets) != 1 {
		t.Fatalf("snapshot: %d targets, want 1", len(snap.Targets))
	}
}
