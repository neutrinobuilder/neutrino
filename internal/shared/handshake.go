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

package shared

import (
	"crypto/mlkem"
	"encoding/json"
)

// HandshakeVersion is the current version of the handshake protocol. A
// peer with any other version is rejected explicitly and immediately.
// Version 6: both sides authenticate with their device key (hybrid
// Ed25519 + ML-DSA-65 signature over the whole exchange), the client names
// the room it wants to enter, and the key exchange is hybrid X25519 +
// ML-KEM-768.
const HandshakeVersion = 6

// HandshakeErrorCode is the error code sent by the server before closing the WebSocket.
type HandshakeErrorCode string

const (
	// ErrNotMember: the room does not exist on this host, or the identity
	// of the connecting device is not one of its members.
	ErrNotMember HandshakeErrorCode = "not_member"
	// ErrUnknownIdentity: the connecting device is not a valid device of
	// any known identity in the host's graph.
	ErrUnknownIdentity  HandshakeErrorCode = "unknown_identity"
	ErrInvalidSignature HandshakeErrorCode = "invalid_signature"
	ErrVersionMismatch  HandshakeErrorCode = "version_mismatch"
	// ErrMissingHybridKEM: HandshakeVersion matches but the expected
	// ML-KEM-768 field is absent or of the wrong length, malformed
	// payload, distinct from an actual version_mismatch (where the version
	// itself doesn't match).
	ErrMissingHybridKEM HandshakeErrorCode = "missing_hybrid_kem"
	// ErrAlreadyConnected: a DIFFERENT device of the same identity is
	// already connected to this room, "one device per identity per room".
	// Arrives after ClientHello.Sig has been verified: a room-level
	// rejection, closed with the same mechanism as the others so the
	// client can tell it apart (see client.ErrAlreadyConnectedElsewhere).
	ErrAlreadyConnected HandshakeErrorCode = "already_connected"
)

// CloseBanned is the reason of the close frame with which the host ends
// the connection of a member it removed from the room (/grp-ban).
const CloseBanned = "banned"

// ClientHello is the first WebSocket message sent by the client. Device
// is the client's device public key (keymodel.DevicePub, JSON), Chain the
// certificates of its identity's graph (JSON list of keymodel.DeviceCert),
// so the host can add a device it does not know yet; Sig is the device's
// hybrid signature (keymodel.HybridSig, JSON) of keymodel.ClientHelloMsg.
type ClientHello struct {
	Version     int    `json:"version"`
	RoomID      string `json:"room_id"`
	NonceClient []byte `json:"nonce_client"` // 32 random bytes
	SessionPub  []byte `json:"session_pub"`  // ephemeral X25519 for ECDH handshake
	// MLKEMPub is the ephemeral ML-KEM-768 encapsulation key (1184 bytes),
	// generated on every connection like SessionPub, mandatory. The server
	// uses it for Encapsulate() and replies with ServerHello.MLKEMCiphertext;
	// the resulting shared secret combines with the X25519 one in
	// DeriveSessionKey.
	MLKEMPub []byte          `json:"mlkem_pub"`
	Username string          `json:"username"`  // display name in the room
	ECIESPub string          `json:"ecies_pub"` // base64 X25519, public key for peer-to-peer ECIES
	Device   json.RawMessage `json:"device"`
	Chain    json.RawMessage `json:"chain,omitempty"`
	Sig      json.RawMessage `json:"sig"`
}

// ServerHello is the server's reply to ClientHello: Device is the host's
// device public key, Sig its hybrid signature of keymodel.ServerHelloMsg.
type ServerHello struct {
	NonceServer []byte `json:"nonce_server"` // 32 random bytes
	SessionPub  []byte `json:"session_pub"`  // X25519 pubkey, 32 bytes
	// MLKEMCiphertext is the ML-KEM-768 ciphertext (1088 bytes) produced by
	// Encapsulate() against ClientHello.MLKEMPub, mandatory.
	MLKEMCiphertext []byte          `json:"mlkem_ciphertext"`
	Device          json.RawMessage `json:"device"`
	Sig             json.RawMessage `json:"sig"`
}

// HandshakeResult contains everything needed after a successful handshake.
type HandshakeResult struct {
	SessionKey   []byte // 32 bytes, AES-256-GCM key for the channel
	PeerUsername string // username declared by the client
	PeerECIESPub string // base64 X25519, peer's ECIES public key (for sender key)
	RoomID       string // room the client entered
	// Label is the username the host assigned to the member when it
	// invited it, overrides PeerUsername if non-empty.
	Label string
	// IdentityPub is the identity key of the member the connecting device
	// belongs to, as the host knows it: the member's identifier in the
	// room.
	IdentityPub []byte
	// DeviceID identifies the connecting device (keymodel.KeyID): together
	// with IdentityPub it tells a reconnection of the same device apart
	// from another device of the same identity.
	DeviceID []byte
	// Member is the member with the connecting device as the host shows
	// it to the other members (keymodel.Member, encoded).
	Member string
	// PeerMLKEMPub is the ephemeral ML-KEM-768 encapsulation key declared by
	// the client in this handshake (ClientHello.MLKEMPub), relayed to the
	// other members so the delivery of sender_key is hybrid.
	PeerMLKEMPub []byte
	// HostDevice is, client-side only, the host's device that answered
	// the handshake, encoded (keymodel.DevicePub).
	HostDevice []byte
	// ClientMLKEMDecap is the ML-KEM-768 decapsulation key generated by
	// DoClientHandshake for THIS connection, populated ONLY client-side.
	// The client keeps it for the whole connection to decapsulate the
	// hybrid sender_key payloads that peers encrypt toward the same
	// MLKEMPub already announced in the handshake.
	ClientMLKEMDecap *mlkem.DecapsulationKey768
}
