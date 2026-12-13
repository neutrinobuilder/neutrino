package keystore

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// sealKnockAt seals, from ks's device to recipient's, a knock with body
// kp and chain signed at time at.
func sealKnockAt(t *testing.T, ks, recipient *Keystore, kp shared.KnockPayload, chain []keymodel.DeviceCert, at int64) []byte {
	t.Helper()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	to, err := recipient.ModelDevicePub()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(kp)
	env, err := keymodel.SealKnock(me, chain, nil, keymodel.KnockExtra{}, to, body, at)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(shared.KnockEnvelope{Tag: env.Tag, Payload: env.Payload})
	return out
}

// TestAttackKnockReplay: a copy of a knock already opened is dropped,
// whoever sends it; the sender's retry of a knock the receiver could not
// deliver (ForgetKnock) is accepted.
func TestAttackKnockReplay(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	for _, ks := range []*Keystore{alice, bob} {
		ks.SetNetKind(transport.KindTor)
	}
	befriend(t, alice, bob)
	body := sealKnockAt(t, bob, alice, shared.KnockPayload{Type: "wake", GroupID: "g1"}, nil, time.Now().Unix())
	if kp, _, err := alice.OpenKnock(body); err != nil || kp.Type != "wake" {
		t.Fatalf("first copy: %v %q", err, kp.Type)
	}
	if _, _, err := alice.OpenKnock(body); !errors.Is(err, ErrKnockReplay) {
		t.Fatalf("second copy: %v, want replay", err)
	}
	alice.ForgetKnock(body)
	if _, _, err := alice.OpenKnock(body); err != nil {
		t.Fatalf("retry after an undelivered copy: %v", err)
	}
}

// TestAttackKnockStale: a knock signed more than two hours ago, or more
// than one hour ahead, delivers no event, but the certificates it
// carries still enter the graph (the rescue pod seals its revocations in
// advance).
func TestAttackKnockStale(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	words, _ := bob.Mnemonic()
	data, err := bob.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bob2, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*Keystore{alice, bob, bob2} {
		ks.SetNetKind(transport.KindTor)
	}
	befriend(t, alice, bob)
	now := time.Now().Unix()
	for name, at := range map[string]int64{
		"three hours ago": now - 3*3600,
		"two hours ahead": now + 2*3600,
	} {
		body := sealKnockAt(t, bob, alice, shared.KnockPayload{Type: "wake", GroupID: name}, nil, at)
		if _, _, err := alice.OpenKnock(body); !errors.Is(err, ErrKnockStale) {
			t.Fatalf("knock signed %s: %v, want stale", name, err)
		}
	}
	bob.AppendKnownDevice(bob2.OwnDeviceRecord())
	bob.EndorseDeviceRecord(bob2.OwnDeviceRecord())
	d2, _ := bob2.ModelDevice()
	body := sealKnockAt(t, bob, alice, shared.KnockPayload{Type: "graph_news"}, bob.OwnChain(), now-24*3600)
	if _, _, err := alice.OpenKnock(body); !errors.Is(err, ErrKnockStale) {
		t.Fatalf("knock signed a day ago: %v, want stale", err)
	}
	c, _ := alice.GetContactByPub(bob.IdentityPubKey())
	if _, ok := c.ModelGraph.Device(d2.ID()); !ok {
		t.Fatal("the certificates of a stale knock did not enter the graph")
	}
}
