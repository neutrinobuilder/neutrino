package keymodel

import (
	"crypto/ed25519"
	"encoding/base64"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Room messages. Every frame a device signs inside a room is built here,
// each with its own domain, so a signature made for one kind never
// verifies as another.

// ClientHelloMsg is what a device signs to enter room roomID: everything
// it sends in the first message of the handshake.
func ClientHelloMsg(roomID string, nonce, sessionPub, kemPub []byte, ecies, username string) []byte {
	return newEncoder("room-client-hello").str(roomID).bytes(nonce).bytes(sessionPub).bytes(kemPub).str(ecies).str(username).out()
}

// ServerHelloMsg is what the host's device signs in reply: both halves of
// the exchange, so the reply is bound to that one hello.
func ServerHelloMsg(roomID string, nonceClient, nonceServer, sessionPubClient, sessionPubServer, kemCiphertext []byte) []byte {
	return newEncoder("room-server-hello").str(roomID).bytes(nonceClient).bytes(nonceServer).bytes(sessionPubClient).bytes(sessionPubServer).bytes(kemCiphertext).out()
}

// Sign signs msg, which must come from one of this package's message
// builders, with both halves of the device's signing key.
func (k *DeviceKey) Sign(msg []byte) HybridSig { return k.signer.sign(msg) }

// RoomMsgMsg is what a device signs for a message it sends in room roomID:
// the ratchet position (kid, idx), its own sequence, the message id and
// the ciphertext.
func RoomMsgMsg(roomID, kid string, idx, mseq, msgID uint64, ciphertext string) []byte {
	return newEncoder("room-msg").str(roomID).str(kid).u64(idx).u64(mseq).u64(msgID).str(ciphertext).out()
}

// FileAnnounceMsg is what a device signs to announce a file in room
// roomID: the transfer, the hash of its ciphertext and the time.
func FileAnnounceMsg(roomID, transferID string, hash []byte, ts string) []byte {
	return newEncoder("room-file-announce").str(roomID).str(transferID).bytes(hash).str(ts).out()
}

// EncodeSig returns sig as text for a frame.
func EncodeSig(sig HybridSig) string {
	return base64.StdEncoding.EncodeToString(append(append([]byte(nil), sig.Ed...), sig.MLDSA...))
}

// DecodeSig parses a signature encoded by EncodeSig.
func DecodeSig(s string) (HybridSig, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize+mldsa65.SignatureSize {
		return HybridSig{}, ErrBadSignature
	}
	return HybridSig{Ed: b[:ed25519.SignatureSize], MLDSA: b[ed25519.SignatureSize:]}, nil
}

// PromoteMsg is what a device signs to offer its identity card to another
// member of room roomID (/grp-promote): the card and the time.
func PromoteMsg(roomID, card, ts string) []byte {
	return newEncoder("room-promote").str(roomID).str(card).str(ts).out()
}

// IndoorProofMsg is what each side of an indoor (LAN) sync session signs
// with the identity root: its role and the session's transcript (both
// nonces, both ephemeral X25519 keys, the initiator's ML-KEM-768 key and
// the responder's ciphertext), so a proof is bound to that one session
// and never reusable for the other role.
func IndoorProofMsg(initiator bool, transcript []byte) []byte {
	role := "responder"
	if initiator {
		role = "initiator"
	}
	return newEncoder("indoor-proof").str(role).bytes(transcript).out()
}

// SignIndoorProof signs IndoorProofMsg with both halves of the root.
func (k *RootKey) SignIndoorProof(initiator bool, transcript []byte) HybridSig {
	return k.signer.sign(IndoorProofMsg(initiator, transcript))
}
