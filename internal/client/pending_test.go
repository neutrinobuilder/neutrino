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
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// TestSendRegistersPendingForKnownRecipients covers the reliable
// delivery queue's base case: a successful send to a known recipient
// (RegisterUser) stays tracked as unconfirmed until its ack arrives.
func TestSendRegistersPendingForKnownRecipients(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))

	if _, err := cli.Send(context.Background(), "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := cli.PendingCountFor("uid1"); got != 1 {
		t.Errorf("PendingCountFor(uid1): want 1, got %d", got)
	}
	if age, has := cli.OldestPendingAge(); !has || age < 0 {
		t.Errorf("OldestPendingAge: want a value, got has=%v age=%v", has, age)
	}
}

// TestSendBlockedByBackpressureDoesNotAdvanceState covers the pending
// slot cap (PendingSlotLimit): once the threshold toward a recipient is
// exceeded, a new Send must stop BEFORE touching ratchet/outMsgSeq, a
// blocked attempt must never consume a chain step for a message that
// wasn't even written to the wire.
func TestSendBlockedByBackpressureDoesNotAdvanceState(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.SetPendingLimits(2, time.Hour, time.Hour, 0) // long backoff/escalation: irrelevant here

	for i := 0; i < 2; i++ {
		if _, err := cli.Send(context.Background(), "msg"); err != nil {
			t.Fatalf("Send #%d: %v", i, err)
		}
	}
	idxBefore := cli.senderMsgIdx
	seqBefore := cli.outMsgSeq

	_, err := cli.Send(context.Background(), "one message too many")
	var bp *BackpressureError
	if !errors.As(err, &bp) {
		t.Fatalf("want *BackpressureError, got %v", err)
	}
	if !errors.Is(err, ErrPendingBackpressure) {
		t.Error("errors.Is(err, ErrPendingBackpressure) must be true")
	}
	if cli.senderMsgIdx != idxBefore || cli.outMsgSeq != seqBefore {
		t.Errorf("ratchet state advanced by a blocked Send: idx %d→%d, outMsgSeq %d→%d",
			idxBefore, cli.senderMsgIdx, seqBefore, cli.outMsgSeq)
	}
}

// TestSenderKeyDeliveriesDontBlockSend: a rotation in a room of six
// sends the new sender_key to every peer, each delivery pending until
// that peer acks; a chat message sent right after must still go out,
// only chat messages count toward the slot limit.
func TestSenderKeyDeliveriesDontBlockSend(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.SetPendingLimits(5, time.Hour, time.Hour, 0)
	for i := 0; i < 6; i++ {
		uid := fmt.Sprintf("uid%d", i)
		peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cli.RegisterSessionPub(uid, base64.StdEncoding.EncodeToString(peerPriv.PublicKey().Bytes()))
		cli.RegisterMLKEMPub(uid, randMLKEMPub(t))
		cli.RegisterUser(uid, fmt.Sprintf("peer%d", i), testIdentity(uid))
	}

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	if got := cli.PendingCountFor("uid0"); got != 1 {
		t.Fatalf("sender_key delivery toward uid0 not pending: PendingCountFor=%d", got)
	}
	if _, err := cli.Send(context.Background(), "right after the rotation"); err != nil {
		t.Fatalf("Send after a rotation toward six peers: %v", err)
	}
}

// expectNoFrame fails if a frame arrives within a short window.
func expectNoFrame(t *testing.T, frames <-chan map[string]any, what string) {
	t.Helper()
	select {
	case f := <-frames:
		t.Fatalf("%s: unexpected frame %#v", what, f)
	case <-time.After(50 * time.Millisecond):
	}
}

// nextFrame returns the next captured frame or fails after 2s.
func nextFrame(t *testing.T, frames <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case f := <-frames:
		return f
	case <-time.After(2 * time.Second):
		t.Fatal("frame never arrived")
		return nil
	}
}

// TestSendSenderKeyReliableSkipsPeerServedByRotation: a peer that got
// the new sender_key from the rotation itself receives no second copy
// when the distribution retry asks again.
func TestSendSenderKeyReliableSkipsPeerServedByRotation(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	if f := nextFrame(t, frames); f["type"] != "sender_key" {
		t.Fatalf("rotation frame: %#v, want a sender_key", f)
	}
	if err := cli.SendSenderKeyReliable(context.Background(), "uid1"); err != nil {
		t.Fatalf("SendSenderKeyReliable: %v", err)
	}
	expectNoFrame(t, frames, "retry after the rotation")
	if got := cli.PendingCountFor("uid1"); got != 1 {
		t.Errorf("PendingCountFor(uid1): %d, want 1 (the rotation's delivery only)", got)
	}
}

// TestSendSenderKeyReliableRespectsDeferral: a peer whose new
// sender_key was deferred by the rotation (backlog of the previous
// generation still unacknowledged) doesn't get it from the distribution
// retry either, only once the backlog is acknowledged.
func TestSendSenderKeyReliableRespectsDeferral(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))

	msgID, err := cli.Send(context.Background(), "old generation")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	nextFrame(t, frames)
	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	expectNoFrame(t, frames, "rotation with a backlog")
	if err := cli.SendSenderKeyReliable(context.Background(), "uid1"); err != nil {
		t.Fatalf("SendSenderKeyReliable: %v", err)
	}
	expectNoFrame(t, frames, "retry while the delivery is deferred")

	if !cli.HandleAck("uid1", msgID) {
		t.Fatal("HandleAck: deferred sender_key not reported ready")
	}
	cli.FlushDeferredKeyDistributions(context.Background())
	if f := nextFrame(t, frames); f["type"] != "sender_key" {
		t.Fatalf("frame after the backlog ack: %#v, want the deferred sender_key", f)
	}
}

// TestSendSenderKeyReliableServesPeerMissedByRotation: a peer whose
// ML-KEM key was still unknown at rotation time is skipped by the
// rotation and served by the distribution retry, exactly once.
func TestSendSenderKeyReliableServesPeerMissedByRotation(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))

	if err := cli.RotateSenderKey(context.Background()); err != nil {
		t.Fatalf("RotateSenderKey: %v", err)
	}
	expectNoFrame(t, frames, "rotation toward a peer without ML-KEM key")

	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	if err := cli.SendSenderKeyReliable(context.Background(), "uid1"); err != nil {
		t.Fatalf("SendSenderKeyReliable: %v", err)
	}
	if f := nextFrame(t, frames); f["type"] != "sender_key" {
		t.Fatalf("retry frame: %#v, want a sender_key", f)
	}
	if err := cli.SendSenderKeyReliable(context.Background(), "uid1"); err != nil {
		t.Fatalf("second SendSenderKeyReliable: %v", err)
	}
	expectNoFrame(t, frames, "second retry")
}

// TestHandleAckClearsPendingEntry verifies that a received ack removes
// the recipient from the waiting list and, when it's the last one, the
// entire entry.
func TestHandleAckClearsPendingEntry(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))

	msgID, err := cli.Send(context.Background(), "ciao")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := cli.PendingCountFor("uid1"); got != 1 {
		t.Fatalf("PendingCountFor before the ack: want 1, got %d", got)
	}
	if cli.HandleAck("uid1", msgID) {
		t.Error("HandleAck reported a deferred sender_key ready with no rotation pending")
	}
	if got := cli.PendingCountFor("uid1"); got != 0 {
		t.Errorf("PendingCountFor after the ack: want 0, got %d", got)
	}
	if _, has := cli.OldestPendingAge(); has {
		t.Error("OldestPendingAge must be absent after the only pending message was confirmed")
	}
}

// TestMemberAwayKeepsChatWaiting: a member that leaves or crashes
// stays a recipient of the chat messages it has not confirmed, as the
// server keeps queueing them for it. Its departed session no longer
// counts, nor do the messages in the room's view of what is still to
// confirm (PendingTotal); once it is back with a new session the
// messages wait on that session, and its ack closes them.
func TestMemberAwayKeepsChatWaiting(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("alice"))

	msgID, err := cli.Send(context.Background(), "ciao")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	cli.HandleServerAck(msgID, 1)
	cli.UnregisterUser("uid1")
	if got := cli.PendingCountFor("uid1"); got != 0 {
		t.Errorf("PendingCountFor the departed session: want 0, got %d", got)
	}
	if got := cli.PendingTotal(); got != 0 {
		t.Errorf("PendingTotal with the only recipient away: want 0, got %d", got)
	}

	cli.RegisterUser("uid2", "alice", testIdentity("alice"))
	if got := cli.PendingCountFor("uid2"); got != 1 {
		t.Fatalf("PendingCountFor the member back: want 1, got %d", got)
	}
	if got := cli.PendingTotal(); got != 1 {
		t.Fatalf("PendingTotal with the member back: want 1, got %d", got)
	}
	cli.HandleAck("uid2", msgID)
	if got := cli.PendingCountFor("uid2"); got != 0 {
		t.Errorf("PendingCountFor after the ack: want 0, got %d", got)
	}
}

// TestBannedMemberNoLongerWaitedOn: a banned member (ForgetMember) is
// no longer a recipient, a message waiting only on it is done.
func TestBannedMemberNoLongerWaitedOn(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("alice"))
	msgID, err := cli.Send(context.Background(), "ciao")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	cli.HandleServerAck(msgID, 1)
	key := cli.LookupMemberKey("uid1")
	cli.UnregisterUser("uid1")
	cli.ForgetMember(key)
	cli.RegisterUser("uid2", "alice", testIdentity("alice"))
	if got := cli.PendingCountFor("uid2"); got != 0 {
		t.Errorf("message still waiting on a banned member: %d", got)
	}
	if _, err := cli.Send(context.Background(), "after"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := cli.PendingCountFor("uid2"); got != 1 {
		t.Errorf("a member registered again after the ban is a recipient again: want 1, got %d", got)
	}
}

// TestDropPendingEmptiesQueue: once this identity is no longer a member
// of the room (client.ErrNotRoomMember) nothing sent waits any more.
func TestDropPendingEmptiesQueue(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, _ := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("alice"))
	if _, err := cli.Send(context.Background(), "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := cli.PendingTotal(); got != 1 {
		t.Fatalf("PendingTotal before: want 1, got %d", got)
	}
	cli.DropPending()
	if got := cli.PendingTotal(); got != 0 {
		t.Fatalf("PendingTotal after DropPending: want 0, got %d", got)
	}
}

// TestMemberBackGetsReencryptedBacklog: a chat message sent while its
// only recipient was away is re-encrypted under a new generation once
// that member is back with a new session and the message is past the
// TTL: the new session can decrypt only from its sender_key on.
func TestMemberBackGetsReencryptedBacklog(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("alice"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.SetPendingLimits(5, time.Hour, time.Hour, 20*time.Millisecond)
	cli.UnregisterUser("uid1")

	msgID, err := cli.Send(context.Background(), "while away")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	<-frames
	cli.HandleServerAck(msgID, 1)
	time.Sleep(30 * time.Millisecond)
	cli.RetryDue(context.Background())
	select {
	case f := <-frames:
		t.Fatalf("re-encrypted while the only recipient is away: %#v", f)
	case <-time.After(20 * time.Millisecond):
	}

	cli.RegisterUser("uid2", "alice", testIdentity("alice"))
	cli.RegisterSessionPub("uid2", randPub(t))
	cli.RegisterMLKEMPub("uid2", randMLKEMPub(t))
	cli.RetryDue(context.Background())
	var gotKey, gotMsg bool
	for !(gotKey && gotMsg) {
		select {
		case f := <-frames:
			switch f["type"] {
			case "sender_key":
				gotKey = f["to_user_id"] == "uid2"
			case nil, "":
				if mid, _ := f["msg_id"].(string); mid == strconv.FormatUint(msgID, 10) {
					gotMsg = true
				}
			}
		case <-time.After(time.Second):
			t.Fatalf("member back: new sender_key %v, message re-encrypted %v", gotKey, gotMsg)
		}
	}
}

// TestRetryDueResendsSameFrameVerbatim covers the queue's central design
// constraint: a retransmission resends EXACTLY the frame already written
// the first time (same ciphertext, same idx/kid/mseq), never a new
// ratchet step for a message still unconfirmed.
func TestRetryDueResendsSameFrameVerbatim(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.SetPendingLimits(5, 10*time.Millisecond, time.Hour, 0)

	if _, err := cli.Send(context.Background(), "ciao"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var first map[string]any
	select {
	case first = <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("first frame never arrived")
	}

	time.Sleep(20 * time.Millisecond) // exceeds the 10ms backoff set above
	if n := cli.RetryDue(context.Background()); n != 1 {
		t.Fatalf("RetryDue: want 1 retransmission, got %d", n)
	}

	var second map[string]any
	select {
	case second = <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("retransmitted frame never arrived")
	}

	for _, field := range []string{"text", "idx", "kid", "mseq", "msg_id"} {
		if first[field] != second[field] {
			t.Errorf("field %q differs between the original send and the retransmission: %#v vs %#v", field, first[field], second[field])
		}
	}

	// A second round, right after, must not retry: the just-doubled
	// backoff hasn't expired yet.
	if n := cli.RetryDue(context.Background()); n != 0 {
		t.Errorf("RetryDue right after a retransmission: want 0 (doubled backoff not expired), got %d", n)
	}
}

// TestRetryDueReencryptsPastTTL covers the message TTL: once an
// unacknowledged message is older than the TTL, RetryDue rotates the
// sender_key, sends the new key right away, and re-encrypts EVERY
// unacknowledged message under the new generation, in original order,
// with the same msg_id and mseq.
func TestRetryDueReencryptsPastTTL(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.SetPendingLimits(5, time.Hour, time.Hour, 50*time.Millisecond)

	next := func() map[string]any {
		t.Helper()
		select {
		case f := <-frames:
			return f
		case <-time.After(2 * time.Second):
			t.Fatal("frame never arrived")
			return nil
		}
	}

	var orig []map[string]any
	for _, text := range []string{"one", "two"} {
		msgID, err := cli.Send(context.Background(), text)
		if err != nil {
			t.Fatalf("Send: %v", err)
		}
		orig = append(orig, next())
		cli.HandleServerAck(msgID, uint64(len(orig)))
	}

	if n := cli.RetryDue(context.Background()); n != 0 {
		t.Fatalf("RetryDue within the TTL: %d retransmissions, want 0", n)
	}
	select {
	case f := <-frames:
		t.Fatalf("unexpected frame within the TTL: %#v", f)
	case <-time.After(20 * time.Millisecond):
	}

	time.Sleep(60 * time.Millisecond)
	cli.RetryDue(context.Background())

	if f := next(); f["type"] != "sender_key" || f["to_user_id"] != "uid1" {
		t.Fatalf("first frame after the TTL: %#v, want the new sender_key for uid1", f)
	}
	for i, o := range orig {
		f := next()
		if f["msg_id"] != o["msg_id"] || f["mseq"] != o["mseq"] {
			t.Errorf("re-encrypted #%d: msg_id/mseq %v/%v, want %v/%v", i, f["msg_id"], f["mseq"], o["msg_id"], o["mseq"])
		}
		if f["kid"] == o["kid"] || f["text"] == o["text"] {
			t.Errorf("re-encrypted #%d still under the old generation", i)
		}
		if f["idx"] != float64(i) {
			t.Errorf("re-encrypted #%d: idx %v, want %d", i, f["idx"], i)
		}
	}
	if got := cli.MessagesSinceRotation(); got != 2 {
		t.Errorf("MessagesSinceRotation after re-encrypting 2 messages: %d, want 2", got)
	}
	if got := cli.PendingCountFor("uid1"); got != 3 {
		t.Errorf("PendingCountFor(uid1): %d, want 3 (2 messages + the new sender_key)", got)
	}
}

// TestRetryDueKeepsGenerationWhileDisconnected: an unacknowledged
// message past the TTL with the connection lost starts no new sender_key
// generation; after reconnecting the next round re-encrypts it once.
func TestRetryDueKeepsGenerationWhileDisconnected(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.SetPendingLimits(5, time.Hour, time.Hour, 50*time.Millisecond)

	msgID, err := cli.Send(context.Background(), "one")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	<-frames
	cli.HandleServerAck(msgID, 1)
	kid := cli.SenderKeyIDForTest()

	cli.dropConn(conn)
	time.Sleep(60 * time.Millisecond)
	for range 3 {
		cli.RetryDue(context.Background())
	}
	if cli.SenderKeyIDForTest() != kid {
		t.Fatal("new sender_key generation started while disconnected")
	}

	cli.Conn = conn
	cli.RetryDue(context.Background())
	if cli.SenderKeyIDForTest() == kid {
		t.Fatal("expired message not re-encrypted after reconnecting")
	}
}

// TestOwnSessionIsNotARecipient: the server lists our own session among
// the members; a message confirmed by every other member is no longer
// pending and is never re-encrypted at the TTL, as it would be if it
// waited on our own confirmation.
func TestOwnSessionIsNotARecipient(t *testing.T) {
	cli := New("127.0.0.1", 0, "me", "", false, DeviceAuth{})
	conn, frames := newCapturingTestWSConn(t)
	cli.Conn = conn
	cli.RegisterUser("uid-self", "me", testIdentity("uid-self"))
	cli.RegisterSessionPub("uid-self", base64.StdEncoding.EncodeToString(cli.sessionPriv.PublicKey().Bytes()))
	cli.RegisterUser("uid1", "alice", testIdentity("uid1"))
	cli.RegisterSessionPub("uid1", randPub(t))
	cli.RegisterMLKEMPub("uid1", randMLKEMPub(t))
	cli.SetPendingLimits(5, time.Hour, time.Hour, 50*time.Millisecond)

	msgID, err := cli.Send(context.Background(), "ciao")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	<-frames
	cli.HandleServerAck(msgID, 1)
	if got := cli.PendingCountFor("uid-self"); got != 0 {
		t.Fatalf("waiting on our own session: %d messages", got)
	}
	cli.HandleAck("uid1", msgID)
	if _, has := cli.OldestPendingAge(); has {
		t.Fatal("message still pending after every other member confirmed it")
	}
	time.Sleep(60 * time.Millisecond)
	cli.RetryDue(context.Background())
	select {
	case f := <-frames:
		t.Fatalf("frame after the TTL for a confirmed message: %#v", f)
	case <-time.After(30 * time.Millisecond):
	}
}
