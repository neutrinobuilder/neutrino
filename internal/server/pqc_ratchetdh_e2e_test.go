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

package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	"neutrino/internal/client"
	serverhs "neutrino/internal/server"
)

// TestDeviceSignatureWithRatchetDHTwoMemberRoom covers a real
// bidirectional exchange (A→B, B→A, then two more rounds) in a
// two-member room (ratchetDH active) through the server: the DH mix
// (which depends on idx/dh/dhr inside the ciphertext) and the sender
// device's hybrid signature, checked against the member credentials the
// host relays ("member" after init, user_joined), must stay correct
// message by message.
func TestDeviceSignatureWithRatchetDHTwoMemberRoom(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	registry := serverhs.NewRoomRegistry()
	auth := newTestAuth(t)
	identityPubA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityPubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devA := newTestDevice(t)
	devB := newTestDevice(t)
	registry.AddMember("room-pqc-dh", identityPubA, "alice")
	auth.accept(devA, identityPubA)
	registry.AddMember("room-pqc-dh", identityPubB, "bob")
	auth.accept(devB, identityPubB)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		_ = serverhs.RunOnListener(ctx, ln, registry, auth, nil, serverhs.ServerConfig{})
	}()
	waitServing(t, "http://"+ln.Addr().String()+"/health")

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	// ratchetDH=true on both, exactly like a two-member room
	// (cmdInvite/cmdJoin: len(members)==2).
	cliA := client.New(host, port, "alice", "room-pqc-dh", true, auth.clientAuth(devA))
	if err := cliA.Connect(ctx); err != nil {
		t.Fatalf("A: Connect: %v", err)
	}
	cliB := client.New(host, port, "bob", "room-pqc-dh", true, auth.clientAuth(devB))
	if err := cliB.Connect(ctx); err != nil {
		t.Fatalf("B: Connect: %v", err)
	}

	// B reads its own "init" frame (A was already connected) to learn A's
	// session_pub/mlkem_pub, never consumed by Connect() itself, it's up
	// to the caller (tui.go, case "init"), replicated by hand
	// here.
	initB := readUntil(t, ctx, cliB, "init")
	usersB, _ := initB["users"].([]any)
	var aUserID string
	for _, u := range usersB {
		um, _ := u.(map[string]any)
		if um["username"] == "alice" {
			aUserID, _ = um["user_id"].(string)
			cliB.RegisterUser(aUserID, "alice", identityPubA)
			if sp, _ := um["session_pub"].(string); sp != "" {
				cliB.RegisterSessionPub(aUserID, sp)
			}
			if mk := decodeMLKEMPubFieldForTest(um); mk != nil {
				cliB.RegisterMLKEMPub(aUserID, mk)
			}
		}
	}
	if aUserID == "" {
		t.Fatal("B's init: alice not found in users[]")
	}
	// One "member" frame per member present, B's own included.
	for {
		f := readUntil(t, ctx, cliB, "member")
		if uid, _ := f["user_id"].(string); uid != aUserID {
			continue
		}
		if mb, _ := f["member"].(string); !cliB.RegisterMember(aUserID, mb) {
			t.Fatal("B: alice's credentials refused")
		}
		break
	}

	// Bidirectional sender_key exchange, same path as tui.go.
	joinedA := readUntil(t, ctx, cliA, "user_joined")
	bUserID, _ := joinedA["user_id"].(string)
	cliA.RegisterUser(bUserID, "bob", identityPubB)
	if mb, _ := joinedA["member"].(string); !cliA.RegisterMember(bUserID, mb) {
		t.Fatal("A: bob's credentials refused")
	}
	if sp, _ := joinedA["session_pub"].(string); sp != "" {
		cliA.RegisterSessionPub(bUserID, sp)
	}
	if mk := decodeMLKEMPubFieldForTest(joinedA); mk != nil {
		cliA.RegisterMLKEMPub(bUserID, mk)
	}
	if err := cliA.SendSenderKey(ctx, bUserID); err != nil {
		t.Fatalf("A SendSenderKey: %v", err)
	}

	skFrameB := readUntil(t, ctx, cliB, "sender_key")
	payloadB, _ := skFrameB["payload"].(string)
	if err := cliB.StorePeerSenderKey(aUserID, payloadB); err != nil {
		t.Fatalf("B StorePeerSenderKey: %v", err)
	}

	if err := cliB.SendSenderKey(ctx, aUserID); err != nil {
		t.Fatalf("B SendSenderKey: %v", err)
	}
	skFrameA := readUntil(t, ctx, cliA, "sender_key")
	payloadA, _ := skFrameA["payload"].(string)
	if err := cliA.StorePeerSenderKey(bUserID, payloadA); err != nil {
		t.Fatalf("A StorePeerSenderKey: %v", err)
	}

	type step struct {
		from, to *client.Client
		fromName string
		fromOnTo string // the sender's session userID as the recipient knows it
		text     string
	}
	steps := []step{
		{cliA, cliB, "alice", aUserID, "first message A->B"},
		{cliB, cliA, "bob", bUserID, "reply B->A, the DH mix kicks in on B's side"},
		{cliA, cliB, "alice", aUserID, "second A->B, DH mix on A's side too"},
		{cliB, cliA, "bob", bUserID, "second B->A"},
	}

	for i, s := range steps {
		msgID, err := s.from.Send(ctx, s.text)
		if err != nil {
			t.Fatalf("step %d (%s): Send: %v", i, s.fromName, err)
		}

		// The sender must receive its own self-echo.
		echo := readUntil(t, ctx, s.from, "message")
		edata, _ := echo["data"].(map[string]any)
		if parseMsgIDForTest(edata["msg_id"]) != msgID {
			t.Fatalf("step %d (%s): unexpected self-echo msg_id", i, s.fromName)
		}
		if _, _, ok := s.from.TakeSentText(msgID); !ok {
			t.Fatalf("step %d (%s): TakeSentText failed on its own self-echo", i, s.fromName)
		}

		// The recipient receives, decrypts, and checks the signature.
		msg := readUntil(t, ctx, s.to, "message")
		mdata, _ := msg["data"].(map[string]any)
		kid, _ := mdata["kid"].(string)
		rawText, _ := mdata["text"].(string)
		idxF, _ := mdata["idx"].(float64)
		from, plaintext, _ := s.to.DecryptMsg(kid, rawText, uint64(idxF))
		if from != s.fromName || plaintext != s.text {
			t.Fatalf("step %d: decrypt want (%q, %q), got (%q, %q)", i, s.fromName, s.text, from, plaintext)
		}

		mseqF, _ := mdata["mseq"].(float64)
		sig, _ := mdata["sig"].(string)
		if got := s.to.VerifyMsg(s.fromOnTo, kid, uint64(idxF), uint64(mseqF), parseMsgIDForTest(mdata["msg_id"]), rawText, sig); got != client.SigValid {
			t.Errorf("step %d (%s): signature %v, want valid", i, s.fromName, got)
		}
	}
}
