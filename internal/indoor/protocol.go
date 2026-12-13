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

// Package indoor implements "indoor" (LAN) synchronization: two neutrino
// instances that ALREADY hold the same identity (duplicated via `neutrino
// restore`, an offline channel) discover each other on the local
// network, a proprietary UDP multicast, not mDNS, and exchange contact
// lists plus mutual registration as known devices
// (Keystore.KnownDevices) over an encrypted TCP connection.
//
// The session key comes from ephemeral X25519 and ML-KEM-768 keys of the
// session (hybrid: breaking one of the two is not enough), and each side
// proves it holds the same identity by signing the session's transcript
// with the identity root (Ed25519 and ML-DSA-65, both required).
package indoor

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// MulticastAddr is the UDP multicast group/port dedicated to discovery,
// local scope (239.255.0.0/16, IANA "organization-local"), never routed
// beyond the LAN.
const MulticastAddr = "239.255.42.99:42424"

// TCPPort is the preferred port each instance listens on for the actual
// sync session (challenge-response + encrypted payload), after the
// multicast rendezvous. When it is busy the instance listens on a port
// chosen by the system; either way the port is carried in its
// announcement (AnnouncePacket.Port).
const TCPPort = 42425

// ProtocolVersion identifies the packet format, a peer with a different
// version is silently ignored (never a noisy error for a simple build
// mismatch).
const ProtocolVersion = 3

// SessionHKDFInfo is the indoor session's HKDF label, the same role as
// "neutrino-session-x25519-mlkem768-v1" for the WebSocket handshake, a
// separate domain.
const SessionHKDFInfo = "neutrino-indoor-v2"

// SyncWindow is the duration of a /net-indoor-sync session (announce +
// listen): enough to find a peer on the same LAN without staying open
// indefinitely.
const SyncWindow = 60 * time.Second

// AnnounceInterval is how often the multicast announcement repeats for the
// whole duration of SyncWindow.
const AnnounceInterval = 2 * time.Second

// DialGrace is how long the device with the larger instance ID waits,
// after hearing a peer, before dialing it itself: two announcement
// intervals, enough for the peer to dial first when it hears this
// device too.
const DialGrace = 2 * AnnounceInterval

// nonceLen is the byte length of each challenge/response nonce.
const nonceLen = 32

// AnnouncePacket is the packet broadcast on the multicast group, ONLY the
// truncated identity pub hash, never the identity in the clear: even an
// "I'm here" announcement should be limited to those who already know that
// specific identity (anyone on the same network can see it). InstanceID (8
// random bytes, generated once per sync session) lets a process recognize
// and discard its own announcements, multicast loopback is often enabled
// by default on the local host, and two test processes on the same
// machine still share the same identity. Port is the TCP port the
// instance accepts sessions on.
type AnnouncePacket struct {
	Version      int    `json:"v"`
	IdentityHash []byte `json:"h"`
	InstanceID   []byte `json:"i"`
	Port         int    `json:"p"`
}

// IdentityHash computes the truncated (16-byte) hash of an Ed25519
// identity pubkey, used ONLY for the multicast rendezvous (never to
// derive cryptographic material: that comes from the session's
// ephemeral keys, see DeriveSessionKey).
func IdentityHash(identityPub ed25519.PublicKey) []byte {
	sum := sha256.Sum256(identityPub)
	return append([]byte(nil), sum[:16]...)
}

// EncodeAnnounce/DecodeAnnounce serialize AnnouncePacket for the UDP wire.
func EncodeAnnounce(pkt AnnouncePacket) ([]byte, error) {
	return json.Marshal(pkt)
}

func DecodeAnnounce(raw []byte) (AnnouncePacket, error) {
	var pkt AnnouncePacket
	err := json.Unmarshal(raw, &pkt)
	return pkt, err
}

// DeriveSessionKey derives the AES-256-GCM session key from the two
// shared secrets of the session (ephemeral X25519 and ML-KEM-768), salted
// with the two nonces and bound to the transcript, so every session has a
// different key.
func DeriveSessionKey(xShared, kemShared, nonceA, nonceB, transcript []byte) ([]byte, error) {
	secret := append(append([]byte(nil), xShared...), kemShared...)
	salt := append(append([]byte(nil), nonceA...), nonceB...)
	sum := sha256.Sum256(transcript)
	return hkdf.Key(sha256.New, secret, salt, SessionHKDFInfo+string(sum[:]), 32)
}

// SyncPayload is the encrypted content exchanged over the TCP session, in
// both directions (same type, each side sends its OWN): the contact list
// to merge (UnlockedSlot.AddMirroredContacts, the same path as an
// identity update), the sender's OWN DeviceRecord for the shared identity
// (registered on the other side via Keystore.AppendKnownDevice), and
// KnownDevices, every OTHER sibling device the sender
// already knows about, registered via Keystore.MergeKnownDevices so that
// knowledge of a sibling spreads transitively between devices that have
// never synced with each other directly.
// Siblings is the sender's own SiblingEntry followed by every sibling
// it knows, from its devices section (empty from a duress session),
// merged on the other side with UnlockedSlot.MergeSiblings.
type SyncPayload struct {
	Contacts     []keystore.Contact      `json:"contacts,omitempty"`
	Device       keystore.DeviceRecord   `json:"device"`
	KnownDevices []keystore.DeviceRecord `json:"known_devices,omitempty"`
	Siblings     []keystore.SiblingEntry `json:"siblings,omitempty"`
	// DeletedContacts carries the tombstone rows in identity updates and
	// device_sync, so a deletion reaches the siblings without waiting for
	// them to send the deleted contact back.
	DeletedContacts []keystore.DeletedContact `json:"deleted_contacts,omitempty"`
	// News carries the signed items of the identity's own graph
	// (removal requests, declarations, revocations), taken only from a
	// sibling valid in the network.
	News *keymodel.News `json:"news,omitempty"`
}

// MarshalSyncPayload/UnmarshalSyncPayload serialize SyncPayload for
// encryption (shared.Encrypt/Decrypt, the same AES-256-GCM used throughout
// the project, see session.go).
func MarshalSyncPayload(p SyncPayload) ([]byte, error) {
	return json.Marshal(p)
}

func UnmarshalSyncPayload(raw []byte) (SyncPayload, error) {
	var p SyncPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return SyncPayload{}, err
	}
	if len(p.Device.DeviceID) == 0 {
		return SyncPayload{}, errors.New("indoor: payload without DeviceID")
	}
	return p, nil
}
