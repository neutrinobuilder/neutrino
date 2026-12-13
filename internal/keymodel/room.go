package keymodel

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"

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

// IndoorDeviceProofMsg is what each side of an indoor sync session signs
// with its file device key, past the root proofs: its role and the same
// transcript, so the proof shows which device holds the session.
func IndoorDeviceProofMsg(initiator bool, transcript []byte) []byte {
	role := "responder"
	if initiator {
		role = "initiator"
	}
	return newEncoder("indoor-device-proof").str(role).bytes(transcript).out()
}

// DeviceBindingFileMsg is what a device key for the identity of root
// signs in the binding of its record: the DeviceID, in the sibling
// network, of the file device it lives on, and when.
func DeviceBindingFileMsg(root KeyID, fileDeviceID []byte, ts int64) []byte {
	return newEncoder("device-binding-file").id(root).bytes(fileDeviceID).i64(ts).out()
}

// DeviceBindingDeviceMsg is what a file device key signs in the binding
// of a record: the ID of the device key for the identity of root it
// claims as its own, and when.
func DeviceBindingDeviceMsg(root, device KeyID, ts int64) []byte {
	return newEncoder("device-binding-device").id(root).id(device).i64(ts).out()
}

// SignIndoorProof signs IndoorProofMsg with both halves of the root.
func (k *RootKey) SignIndoorProof(initiator bool, transcript []byte) HybridSig {
	return k.signer.sign(IndoorProofMsg(initiator, transcript))
}

// ValidView is what a device tells its siblings of the devices of the
// identity it holds valid at time Ts, signed with its device key: a
// sibling relaying it cannot change it.
type ValidView struct {
	Valid []KeyID   `json:"valid"`
	Ts    int64     `json:"ts"`
	Sig   HybridSig `json:"sig"`
}

// validViewMsg is what a ValidView signs.
func validViewMsg(root, device KeyID, valid []KeyID, ts int64) []byte {
	return newEncoder("device-valid-view").id(root).id(device).ids(valid).i64(ts).out()
}

// NewValidView signs, with device key k of the identity with root
// root, the list of the devices it holds valid at time ts.
func NewValidView(root KeyID, k *DeviceKey, valid []KeyID, ts int64) ValidView {
	return ValidView{Valid: valid, Ts: ts, Sig: k.Signer().Sign(validViewMsg(root, k.ID(), valid, ts))}
}

// Verify reports whether v was signed by device dev of the identity
// with root root.
func (v ValidView) Verify(root KeyID, dev DevicePub) bool {
	return dev.Verify(validViewMsg(root, dev.ID(), v.Valid, v.Ts), v.Sig)
}

// Holds reports whether v lists id as valid.
func (v ValidView) Holds(id KeyID) bool {
	return slices.Contains(v.Valid, id)
}
