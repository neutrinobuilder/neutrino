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

package server

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// RoomAuth is what the handshake needs from the host's keys. Authorize
// returns the identity a connecting device belongs to, after merging
// chain (the certificates the device sent) into the host's graph of that
// identity: ok only for a device valid there (own device included), with
// the member as the host shows it to the others (keymodel.Member,
// encoded). Device and Sign are the host's own device key.
type RoomAuth interface {
	Authorize(device keymodel.DevicePub, chain []keymodel.DeviceCert) (identityPub []byte, member string, ok bool)
	Device() (keymodel.DevicePub, error)
	Sign(msg []byte) (keymodel.HybridSig, error)
}

// DoServerHandshake runs the server-side handshake on a freshly accepted
// WebSocket connection.
//
// Sequence:
//  1. Receive ClientHello
//  2. Verify version and ML-KEM-768 format (encapsulate right away)
//  3. Verify the device's signature, that the device is valid for the host
//     and that its identity is a member of the room
//  4. Claim the identity's slot in the room
//  5. Generate nonce_server and an ephemeral X25519 pair
//  6. Sign both halves of the exchange with the host's device key
//  7. Send ServerHello
//  8. Compute session_key via hybrid X25519+ML-KEM-768 + HKDF
//
// On error, closes the WebSocket with the appropriate code before returning.
//
// isMember returns the label of identityPub in roomID, ok=false if it is
// not one of its members. claimSlot (nil = not enforced) enforces "one device
// per identity per room", called after the device has proven its key and
// before ServerHello: a later rejection would arrive after the client has
// already accepted the connection.
func DoServerHandshake(
	ctx context.Context,
	conn *websocket.Conn,
	auth RoomAuth,
	isMember func(roomID string, identityPub []byte) (label string, ok bool),
	claimSlot func(roomID string, identityPub, deviceID []byte) bool,
) (shared.HandshakeResult, error) {
	reject := func(code shared.HandshakeErrorCode, msg string) (shared.HandshakeResult, error) {
		conn.Close(websocket.StatusPolicyViolation, string(code))
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_reject", code, msg))
	}

	// 1. receive ClientHello
	var hello shared.ClientHello
	if err := wsjson.Read(ctx, conn, &hello); err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_recv_client", err))
	}

	// 2. verify version and the hybrid KEM, then encapsulate right away
	if hello.Version != shared.HandshakeVersion {
		return reject(shared.ErrVersionMismatch, i18n.T("handshake.reject_version", hello.Version))
	}
	if len(hello.MLKEMPub) != mlkem.EncapsulationKeySize768 {
		return reject(shared.ErrMissingHybridKEM, i18n.T("handshake.err_client_mlkem_required"))
	}
	mlkemEK, err := mlkem.NewEncapsulationKey768(hello.MLKEMPub)
	if err != nil {
		return reject(shared.ErrMissingHybridKEM, i18n.T("handshake.err_client_mlkem_required"))
	}
	mlkemSS, mlkemCiphertext := mlkemEK.Encapsulate()

	// 3. the device's signature, its validity for the host, membership
	var dev keymodel.DevicePub
	var sig keymodel.HybridSig
	if json.Unmarshal(hello.Device, &dev) != nil || !dev.Valid() || json.Unmarshal(hello.Sig, &sig) != nil {
		return reject(shared.ErrInvalidSignature, i18n.T("handshake.reject_bad_client_pub"))
	}
	if !dev.Verify(keymodel.ClientHelloMsg(hello.RoomID, hello.NonceClient, hello.SessionPub, hello.MLKEMPub, hello.ECIESPub, hello.Username), sig) {
		return reject(shared.ErrInvalidSignature, i18n.T("handshake.reject_bad_client_pub"))
	}
	if auth == nil {
		return reject(shared.ErrUnknownIdentity, i18n.T("handshake.reject_unknown_identity"))
	}
	var chain []keymodel.DeviceCert
	if len(hello.Chain) > 0 && json.Unmarshal(hello.Chain, &chain) != nil {
		chain = nil
	}
	identityPub, member, ok := auth.Authorize(dev, chain)
	if !ok {
		return reject(shared.ErrUnknownIdentity, i18n.T("handshake.reject_unknown_identity"))
	}
	label, ok := isMember(hello.RoomID, identityPub)
	if !ok {
		return reject(shared.ErrNotMember, i18n.T("handshake.reject_not_member"))
	}
	devID := dev.ID()
	dbg("handshake: room=%s label=%s device=%s", hello.RoomID, label, devID)

	// 4. "one device per identity per room", see claimSlot above
	if claimSlot != nil && !claimSlot(hello.RoomID, identityPub, devID[:]) {
		return reject(shared.ErrAlreadyConnected, i18n.T("handshake.reject_already_connected"))
	}

	// 5. nonce_server + ephemeral X25519 pair
	nonceServer, err := shared.RandomBytes(32)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_nonce_server", err))
	}
	sessionPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_keygen", err))
	}
	sessionPubBytes := sessionPriv.PublicKey().Bytes()

	// 6. ServerHello, signed by the host's device
	hostDev, err := auth.Device()
	if err != nil {
		return reject(shared.ErrUnknownIdentity, i18n.T("handshake.reject_unknown_identity"))
	}
	hostSig, err := auth.Sign(keymodel.ServerHelloMsg(hello.RoomID, hello.NonceClient, nonceServer, hello.SessionPub, sessionPubBytes, mlkemCiphertext))
	if err != nil {
		return reject(shared.ErrUnknownIdentity, i18n.T("handshake.reject_unknown_identity"))
	}
	devJSON, _ := json.Marshal(hostDev)
	sigJSON, _ := json.Marshal(hostSig)
	srvHello := shared.ServerHello{
		NonceServer:     nonceServer,
		SessionPub:      sessionPubBytes,
		MLKEMCiphertext: mlkemCiphertext,
		Device:          devJSON,
		Sig:             sigJSON,
	}

	// 7. send ServerHello
	if err := wsjson.Write(ctx, conn, srvHello); err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_send_server", err))
	}

	// 8. X25519 DH + session key
	clientPub, err := ecdh.X25519().NewPublicKey(hello.SessionPub)
	if err != nil {
		return reject(shared.ErrInvalidSignature, i18n.T("handshake.reject_bad_client_pub"))
	}
	dhSecret, err := sessionPriv.ECDH(clientPub)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_ecdh", err))
	}
	sessionKey, err := shared.DeriveSessionKey(mlkemSS, dhSecret, hello.NonceClient, nonceServer, hello.SessionPub, sessionPubBytes)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_session_key", err))
	}

	return shared.HandshakeResult{
		SessionKey:   sessionKey,
		PeerUsername: hello.Username,
		PeerECIESPub: hello.ECIESPub,
		RoomID:       hello.RoomID,
		Label:        label,
		IdentityPub:  identityPub,
		DeviceID:     devID[:],
		Member:       member,
		PeerMLKEMPub: hello.MLKEMPub,
	}, nil
}
