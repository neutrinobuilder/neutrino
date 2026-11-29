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

// TestRescuePodNoNetworkStopsAtLimit: with no network the pod gives up
// at its limit.
func TestRescuePodNoNetworkStopsAtLimit(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.Transport = nil
	snap := RescuePodSnapshot(st)
	snap.RetryLimit = 100 * time.Millisecond
	if n := runRescuePod(st, snap); n != 0 {
		t.Errorf("reached %d contacts without a network", n)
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
