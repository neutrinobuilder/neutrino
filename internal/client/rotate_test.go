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

package client

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strconv"
	"testing"
	"time"
)

// TestMessagesSinceRotationTracksSendAndResetsOnRotation covers the
// count-based rotation criterion (K messages per generation):
// MessagesSinceRotation advances with every successful Send and resets
// to 0 when RotateSenderKey fires.
func TestMessagesSinceRotationTracksSendAndResetsOnRotation(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn

	for i := 0; i < 3; i++ {
		if _, err := cli.Send(context.Background(), "msg"); err != nil {
			t.Fatalf("Send #%d: %v", i, err)
		}
	}
	if got := cli.MessagesSinceRotation(); got != 3 {
		t.Errorf("MessagesSinceRotation after 3 sends: want 3, got %d", got)
	}

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	if got := cli.MessagesSinceRotation(); got != 0 {
		t.Errorf("MessagesSinceRotation after the rotation: want 0, got %d", got)
	}
}

// TestRotateSenderKeyDistributesImmediatelyWhenQueueEmpty covers the
// normal path: a peer with no pending messages immediately receives the
// new key, over the reliable delivery channel (frame numbered with
// msg_id, tracked in pending.out).
func TestRotateSenderKeyDistributesImmediatelyWhenQueueEmpty(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn

	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cli.RegisterSessionPub("uid1", base64.StdEncoding.EncodeToString(peerPriv.PublicKey().Bytes()))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}

	select {
	case f := <-frames:
		if f["type"] != "sender_key" {
			t.Fatalf("want a type=sender_key frame, got %#v", f)
		}
		if f["to_user_id"] != "uid1" {
			t.Errorf("to_user_id: want uid1, got %v", f["to_user_id"])
		}
		if s, _ := f["msg_id"].(string); s == "" {
			t.Error("msg_id missing or empty on the sender_key frame")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no sender_key frame received")
	}

	if got := cli.PendingCountFor("uid1"); got != 1 {
		t.Errorf("PendingCountFor(uid1) after the distribution: want 1, got %d", got)
	}
}

// TestRotateSenderKeyDefersWhenPeerHasPendingMessages covers why
// RotateSenderKey doesn't distribute unconditionally: if the peer
// still has unconfirmed messages from the PREVIOUS generation, sending
// the new key right away would make it discard (on its side,
// StorePeerSenderKey) exactly the generation it still needs to decrypt
// the backlog. Distribution resumes only once that queue empties
// (FlushDeferredKeyDistributions).
func TestRotateSenderKeyDefersWhenPeerHasPendingMessages(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn

	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cli.RegisterSessionPub("uid1", base64.StdEncoding.EncodeToString(peerPriv.PublicKey().Bytes()))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.RegisterUser("uid1", "alice", testIdentity("uid1")) // known recipient, so Send tracks it in pending.out

	msgID, err := cli.Send(context.Background(), "ciao")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case <-frames: // drain the chat message frame
	case <-time.After(2 * time.Second):
		t.Fatal("chat message frame never arrived")
	}

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}

	select {
	case f := <-frames:
		t.Fatalf("sender_key should not go out right away toward a peer with a non-empty queue, got %#v instead", f)
	case <-time.After(200 * time.Millisecond):
	}

	// The queue toward uid1 empties: the original message's ack arrives
	// and reports the deferred key as ready to send.
	if !cli.HandleAck("uid1", msgID) {
		t.Fatal("HandleAck must report the deferred sender_key as ready once the queue toward uid1 is empty")
	}
	cli.FlushDeferredKeyDistributions(context.Background())

	select {
	case f := <-frames:
		if f["type"] != "sender_key" {
			t.Fatalf("want sender_key after the queue drained, got %#v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sender_key never sent after FlushDeferredKeyDistributions")
	}
}

// TestDeferredKeysKeepEveryNeededGeneration: a rotation while a key is
// still deferred for a peer never drops the deferred generation once a
// message was sent under it, the peer needs it to decrypt that message:
// the keys go out one at a time, oldest first, each once every message
// before it is confirmed. A deferred key with no message under it is
// replaced by the newer one.
func TestDeferredKeysKeepEveryNeededGeneration(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	ctx := context.Background()

	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cli.RegisterSessionPub("uid1", base64.StdEncoding.EncodeToString(peerPriv.PublicKey().Bytes()))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))

	next := func(what string) map[string]any {
		t.Helper()
		select {
		case f := <-frames:
			return f
		case <-time.After(2 * time.Second):
			t.Fatalf("%s never sent", what)
		}
		return nil
	}
	none := func(what string) {
		t.Helper()
		select {
		case f := <-frames:
			t.Fatalf("%s: unexpected frame %#v", what, f)
		case <-time.After(200 * time.Millisecond):
		}
	}
	keyID := func() string {
		cli.peerMu.RLock()
		defer cli.peerMu.RUnlock()
		return cli.senderKeyID
	}
	deferred := func() []string {
		cli.pending.mu.Lock()
		defer cli.pending.mu.Unlock()
		var ids []string
		for _, d := range cli.pending.deferredKeys["uid1"] {
			ids = append(ids, d.keyID)
		}
		return ids
	}
	ackFrame := func(f map[string]any) {
		t.Helper()
		id, err := strconv.ParseUint(f["msg_id"].(string), 10, 64)
		if err != nil {
			t.Fatalf("msg_id: %v", err)
		}
		cli.HandleAck("uid1", id)
	}

	m0, err := cli.Send(ctx, "zero")
	if err != nil {
		t.Fatal(err)
	}
	next("message zero")

	// G1 deferred behind message zero; a rotation before anything is
	// sent under G1 replaces it.
	if err := cli.RotateSenderKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.RotateSenderKey(ctx); err != nil {
		t.Fatal(err)
	}
	g1 := keyID()
	if got := deferred(); len(got) != 1 || got[0] != g1 {
		t.Fatalf("deferred %v, want only the latest %s", got, g1)
	}
	none("sender_key behind message zero")

	m1, err := cli.Send(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	next("message one")
	if err := cli.RotateSenderKey(ctx); err != nil {
		t.Fatal(err)
	}
	g2 := keyID()
	if got := deferred(); len(got) != 2 || got[0] != g1 || got[1] != g2 {
		t.Fatalf("deferred %v, want [%s %s]: message one needs %s", got, g1, g2, g1)
	}

	// Message zero confirmed: G1 goes out, G2 still waits.
	if !cli.HandleAck("uid1", m0) {
		t.Fatal("G1 not ready once message zero is confirmed")
	}
	cli.FlushDeferredKeyDistributions(ctx)
	k1 := next("G1")
	if k1["type"] != "sender_key" {
		t.Fatalf("want sender_key, got %#v", k1)
	}
	if got := deferred(); len(got) != 1 || got[0] != g2 {
		t.Fatalf("deferred %v after sending G1, want [%s]", got, g2)
	}
	cli.FlushDeferredKeyDistributions(ctx)
	none("G2 while G1 and message one are unconfirmed")

	// G1 and message one confirmed: G2 goes out.
	ackFrame(k1)
	if !cli.HandleAck("uid1", m1) {
		t.Fatal("G2 not ready once message one and G1 are confirmed")
	}
	cli.FlushDeferredKeyDistributions(ctx)
	if f := next("G2"); f["type"] != "sender_key" {
		t.Fatalf("want sender_key, got %#v", f)
	}
	if got := deferred(); len(got) != 0 {
		t.Fatalf("deferred %v after sending G2, want none", got)
	}
}

// TestRegisterUserDropsStaleSessionKeys: when a member's session is
// replaced by a new one (RegisterUser with the same identity key and a
// new user_id, as our own session after a reconnect, whose user_left
// never arrives), every sender_key waiting on the old session and every
// distribution deferred for it are dropped: the server discards frames
// toward a session that no longer exists, so they would be resent
// forever.
func TestRegisterUserDropsStaleSessionKeys(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	ctx := context.Background()

	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cli.RegisterSessionPub("uid1", base64.StdEncoding.EncodeToString(peerPriv.PublicKey().Bytes()))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))

	if err := cli.SendSenderKeyReliable(ctx, "uid1"); err != nil {
		t.Fatalf("SendSenderKeyReliable: %v", err)
	}
	if _, err := cli.Send(ctx, "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	for i := 0; i < 2; i++ { // the sender_key and the message, before anything else
		select {
		case <-frames:
		case <-time.After(2 * time.Second):
			t.Fatal("setup frames never arrived")
		}
	}
	if err := cli.RotateSenderKey(ctx); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	waitingOn := func(uid string) (keys int, deferred bool) {
		cli.pending.mu.Lock()
		defer cli.pending.mu.Unlock()
		for _, p := range cli.pending.out {
			if p.src == nil && p.waiting[uid] {
				keys++
			}
		}
		_, deferred = cli.pending.deferredKeys[uid]
		return
	}
	if keys, deferred := waitingOn("uid1"); keys == 0 || !deferred {
		t.Fatalf("setup: sender_keys waiting on uid1 %d, deferred %v; want both", keys, deferred)
	}

	cli.RegisterUser("uid2", "alice", testIdentity("uid1"))

	if keys, deferred := waitingOn("uid1"); keys != 0 || deferred {
		t.Fatalf("old session still has %d sender_keys waiting, deferred %v", keys, deferred)
	}
	cli.FlushDeferredKeyDistributions(ctx)
	cli.RetryDue(ctx)
	select {
	case f := <-frames:
		if f["to_user_id"] == "uid1" {
			t.Fatalf("frame sent to the old session: %#v", f)
		}
	case <-time.After(200 * time.Millisecond):
	}
}
