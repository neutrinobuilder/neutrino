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

package indoor

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// maxFrameLen is the safety cap for a single length-prefixed frame on the
// TCP session, ample for a realistic contact-list/DeviceRecord payload,
// while still protecting against a peer declaring an absurd length.
const maxFrameLen = 4 << 20 // 4 MiB

// sessionAAD/tombstoneReplyAAD/tombstoneAckAAD bind each round's
// encryption to its own distinct protocol step, domain separation
// between the three rounds exchanged over the same session key.
const (
	sessionAAD        = "neutrino-indoor-payload-v1"
	tombstoneReplyAAD = "neutrino-indoor-tombstone-reply-v1"
	tombstoneAckAAD   = "neutrino-indoor-tombstone-ack-v1"
)

// writeFrame writes raw preceded by a 4-byte big-endian length.
func writeFrame(conn net.Conn, raw []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := conn.Write(raw)
	return err
}

// readFrame reads a length-prefixed frame written by writeFrame.
func readFrame(conn net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrameLen {
		return nil, errors.New("indoor: frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// randomNonce generates a challenge/response nonce.
func randomNonce() ([]byte, error) {
	n := make([]byte, nonceLen)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return n, nil
}

// runHandshake runs the three-step hybrid handshake and returns the
// session key, identical on both sides, and the transcript both proofs
// sign:
//
//  1. initiator → nonceA ‖ ephemeral X25519 public ‖ ephemeral ML-KEM-768
//     encapsulation key;
//  2. responder → nonceB ‖ ephemeral X25519 public ‖ ML-KEM ciphertext to
//     the initiator's key ‖ root proof (IndoorProofMsg, responder);
//  3. initiator → root proof (IndoorProofMsg, initiator).
//
// Each proof is checked against the identity's own root: only a device
// holding the same identity completes the session. initiator only
// decides the order of the messages on the wire.
func runHandshake(conn net.Conn, root *keymodel.RootKey, initiator bool) ([]byte, []byte, error) {
	rootPub := root.Public()
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xPub := x.PublicKey().Bytes()

	if initiator {
		nonceA, err := randomNonce()
		if err != nil {
			return nil, nil, err
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		first := append(append(append([]byte(nil), nonceA...), xPub...), dk.EncapsulationKey().Bytes()...)
		if err := writeFrame(conn, first); err != nil {
			return nil, nil, err
		}
		resp, err := readFrame(conn)
		if err != nil {
			return nil, nil, err
		}
		if len(resp) != secondLen+proofLen {
			return nil, nil, errors.New("indoor: malformed handshake reply")
		}
		second, proof := resp[:secondLen], resp[secondLen:]
		nonceB := second[:nonceLen]
		peerX, err := ecdh.X25519().NewPublicKey(second[nonceLen : nonceLen+32])
		if err != nil {
			return nil, nil, err
		}
		transcript := append(append([]byte(nil), first...), second...)
		if !verifyProof(rootPub, false, transcript, proof) {
			return nil, nil, errors.New("indoor: invalid peer proof, not the same identity")
		}
		kemShared, err := dk.Decapsulate(second[nonceLen+32:])
		if err != nil {
			return nil, nil, err
		}
		xShared, err := x.ECDH(peerX)
		if err != nil {
			return nil, nil, err
		}
		if err := writeFrame(conn, encodeProof(root.SignIndoorProof(true, transcript))); err != nil {
			return nil, nil, err
		}
		key, err := DeriveSessionKey(xShared, kemShared, nonceA, nonceB, transcript)
		return key, transcript, err
	}

	first, err := readFrame(conn)
	if err != nil {
		return nil, nil, err
	}
	if len(first) != firstLen {
		return nil, nil, errors.New("indoor: malformed handshake opening")
	}
	nonceA := first[:nonceLen]
	peerX, err := ecdh.X25519().NewPublicKey(first[nonceLen : nonceLen+32])
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(first[nonceLen+32:])
	if err != nil {
		return nil, nil, err
	}
	kemShared, ct := ek.Encapsulate()
	nonceB, err := randomNonce()
	if err != nil {
		return nil, nil, err
	}
	second := append(append(append([]byte(nil), nonceB...), xPub...), ct...)
	transcript := append(append([]byte(nil), first...), second...)
	if err := writeFrame(conn, append(second, encodeProof(root.SignIndoorProof(false, transcript))...)); err != nil {
		return nil, nil, err
	}
	proof, err := readFrame(conn)
	if err != nil {
		return nil, nil, err
	}
	if !verifyProof(rootPub, true, transcript, proof) {
		return nil, nil, errors.New("indoor: invalid peer proof, not the same identity")
	}
	xShared, err := x.ECDH(peerX)
	if err != nil {
		return nil, nil, err
	}
	key, err := DeriveSessionKey(xShared, kemShared, nonceA, nonceB, transcript)
	return key, transcript, err
}

// Lengths of the handshake messages: the opening (nonce, X25519 public,
// ML-KEM-768 encapsulation key), the reply before its proof (nonce,
// X25519 public, ML-KEM-768 ciphertext) and a root proof (Ed25519 and
// ML-DSA-65 signatures).
const (
	firstLen  = nonceLen + 32 + mlkem.EncapsulationKeySize768
	secondLen = nonceLen + 32 + mlkem.CiphertextSize768
	proofLen  = ed25519.SignatureSize + mldsa65.SignatureSize
)

func encodeProof(sig keymodel.HybridSig) []byte {
	return append(append([]byte(nil), sig.Ed...), sig.MLDSA...)
}

func verifyProof(root keymodel.RootPub, initiator bool, transcript, proof []byte) bool {
	if len(proof) != proofLen {
		return false
	}
	sig := keymodel.HybridSig{Ed: proof[:ed25519.SignatureSize], MLDSA: proof[ed25519.SignatureSize:]}
	return root.Verify(keymodel.IndoorProofMsg(initiator, transcript), sig)
}

// exchangeBytes sends myData (encrypted under sessionKey, bound to aad)
// and returns the peer's own, fixed order (initiator writes then
// reads, responder reads then writes) to avoid a deadlock on a single
// TCP connection that is full-duplex but without dedicated
// application-level buffering. The one primitive every round of the
// session (payload, tombstone replies, tombstone acks) is built on.
func exchangeBytes(conn net.Conn, sessionKey []byte, aad string, myData []byte, initiator bool) ([]byte, error) {
	enc, err := shared.Encrypt(sessionKey, myData, []byte(aad))
	if err != nil {
		return nil, err
	}

	send := func() error { return writeFrame(conn, []byte(enc)) }
	recv := func() ([]byte, error) {
		frame, err := readFrame(conn)
		if err != nil {
			return nil, err
		}
		return shared.Decrypt(sessionKey, string(frame), []byte(aad))
	}

	if initiator {
		if err := send(); err != nil {
			return nil, err
		}
		return recv()
	}
	peer, err := recv()
	if err != nil {
		return nil, err
	}
	if err := send(); err != nil {
		return nil, err
	}
	return peer, nil
}

// TombstoneRound bundles the three steps a session runs, after the base
// SyncPayload exchange, to reconcile contact deletions with the peer,
// same explicit reply/ack protocol as the knock channel (device_sync),
// run here over the already-open TCP connection instead of separate
// knocks:
//   - ComputeReplies: given the peer's Contacts just received, returns
//     this side's DeletedContacts rows for any already known deleted
//     locally, sent back to the peer as the tombstone reply.
//   - ApplyAndAck: adopts the peer's own reply rows (deleting any
//     matching live contact, merging ConfirmedSiblings) and returns the
//     IdentityPubs to ack as adopted.
//   - ConfirmAcked: marks peerDeviceID confirmed, on this side's own
//     rows, for every IdentityPub the peer just acked.
type TombstoneRound struct {
	ComputeReplies func(peerContacts []keystore.Contact) []keystore.DeletedContact
	ApplyAndAck    func(replies []keystore.DeletedContact) [][]byte
	ConfirmAcked   func(acked [][]byte, peerDeviceID []byte)
}

// runTombstoneRounds runs TombstoneRound's reply and ack exchanges over
// the same connection/session key as the base payload exchange, using
// peer (just received from exchangePayload) as input.
func runTombstoneRounds(conn net.Conn, sessionKey []byte, peer SyncPayload, initiator bool, round TombstoneRound) error {
	myReplies := round.ComputeReplies(peer.Contacts)
	repliesJSON, err := json.Marshal(myReplies)
	if err != nil {
		return err
	}
	peerRepliesJSON, err := exchangeBytes(conn, sessionKey, tombstoneReplyAAD, repliesJSON, initiator)
	if err != nil {
		return err
	}
	var peerReplies []keystore.DeletedContact
	if err := json.Unmarshal(peerRepliesJSON, &peerReplies); err != nil {
		return err
	}

	myAcks := round.ApplyAndAck(peerReplies)
	acksJSON, err := json.Marshal(myAcks)
	if err != nil {
		return err
	}
	peerAcksJSON, err := exchangeBytes(conn, sessionKey, tombstoneAckAAD, acksJSON, initiator)
	if err != nil {
		return err
	}
	var peerAcks [][]byte
	if err := json.Unmarshal(peerAcksJSON, &peerAcks); err != nil {
		return err
	}
	round.ConfirmAcked(peerAcks, peer.Device.DeviceID)
	return nil
}

// Conversation is an indoor session past its handshake, as a Gate sees
// it: both sides hold the identity root, every exchange is encrypted
// under the session key.
type Conversation struct {
	conn       net.Conn
	key        []byte
	Initiator  bool
	Transcript []byte
}

// Exchange sends data, bound to aad, and returns the peer's own, in the
// session's fixed order (exchangeBytes).
func (c *Conversation) Exchange(aad string, data []byte) ([]byte, error) {
	return exchangeBytes(c.conn, c.key, "neutrino-indoor-gate-"+aad, data, c.Initiator)
}

// Extend moves the session's deadline to d from now, for a step that
// waits for the user.
func (c *Conversation) Extend(d time.Duration) {
	_ = c.conn.SetDeadline(time.Now().Add(d))
}

// Gate runs after the handshake and decides whether the session goes on
// with the exchange of the SyncPayload: full false ends the session
// there, with no payload sent either way.
type Gate func(c *Conversation) (full bool, err error)

// RunSession runs the entire indoor session over an already-established
// TCP connection (dial or accept, see discovery.go): hybrid handshake
// proving both sides hold the identity root, gate (nil lets every
// session through), exchange of the encrypted SyncPayload, then the
// tombstone reply/ack rounds (round); returns the SyncPayload received
// from the peer (the caller merges it, devicenet.MergeSyncData) and
// whether the gate let the exchange happen. initiator = true for
// whoever opened the connection.
func RunSession(conn net.Conn, deadline time.Duration, root *keymodel.RootKey, myPayload SyncPayload, initiator bool, round TombstoneRound, gate Gate) (SyncPayload, bool, error) {
	if root == nil {
		return SyncPayload{}, false, errors.New("indoor: missing identity root")
	}

	_ = conn.SetDeadline(time.Now().Add(deadline))

	sessionKey, transcript, err := runHandshake(conn, root, initiator)
	if err != nil {
		return SyncPayload{}, false, err
	}
	defer func() {
		for i := range sessionKey {
			sessionKey[i] = 0
		}
	}()
	if gate != nil {
		full, err := gate(&Conversation{conn: conn, key: sessionKey, Initiator: initiator, Transcript: transcript})
		if err != nil || !full {
			return SyncPayload{}, false, err
		}
		_ = conn.SetDeadline(time.Now().Add(deadline))
	}

	plain, err := MarshalSyncPayload(myPayload)
	if err != nil {
		return SyncPayload{}, false, err
	}
	peerRaw, err := exchangeBytes(conn, sessionKey, sessionAAD, plain, initiator)
	if err != nil {
		return SyncPayload{}, false, err
	}
	peer, err := UnmarshalSyncPayload(peerRaw)
	if err != nil {
		return SyncPayload{}, false, err
	}

	if err := runTombstoneRounds(conn, sessionKey, peer, initiator, round); err != nil {
		return SyncPayload{}, false, err
	}
	return peer, true, nil
}
