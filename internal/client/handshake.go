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
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// ErrInvalidServerSig signals that ServerHello did not come from a valid
// device of the identity that hosts the room, checkable with errors.Is
// even after Connect/ConnectWithRetry have wrapped the error.
var ErrInvalidServerSig = errors.New("invalid server signature")

// ErrAlreadyConnectedElsewhere signals that the server rejected this
// connection because a DIFFERENT device of OUR OWN identity is already
// connected to this room, "one device per identity per room"
// (shared.ErrAlreadyConnected). Checkable with errors.Is even after the
// localized wrapping by Connect/ConnectWithRetry, distinguishes this case
// (which resolves ONLY when the other device disconnects, never a network
// issue) from a generic failure, for which the caller uses a dedicated
// retry loop instead of the ordinary exponential backoff.
var ErrAlreadyConnectedElsewhere = errors.New("already connected from another device")

// ErrNotRoomMember: the host refused this identity in the room
// (shared.ErrNotMember: removed with /grp-ban, or the room no longer
// exists on the host) or closed the connection because it removed it
// (close reason shared.CloseBanned). No further attempt on the same room
// can succeed: only a new invitation lets this identity back in.
var ErrNotRoomMember = errors.New("not a member of the room")

// DeviceAuth is how a client authenticates in a room: this device's key
// for the identity (Device, Chain, which returns the current certificates
// of its identity's graph, and Sign, which signs with it), VerifyHost,
// which reports whether the device answering for the room is a valid
// device of the identity hosting it, and VerifyMember, which reports
// whether the device of a member, as the host shows it, can be trusted:
// valid in this identity's own graph for itself or a contact, certified
// by its root for any other member. Open decrypts what a member sealed
// to this device. internal/client never sees the private key.
type DeviceAuth struct {
	Device       keymodel.DevicePub
	Chain        func() []keymodel.DeviceCert
	Sign         func(msg []byte) (keymodel.HybridSig, error)
	Open         func(sealed string) ([]byte, error)
	VerifyHost   func(keymodel.DevicePub) bool
	VerifyMember func(identityPub []byte, m keymodel.Member) bool
}

// DoClientHandshake performs the client-side handshake on an already
// open WebSocket connection to the host of room roomID.
//
// Sequence:
//  1. Generate nonce_client and an ephemeral X25519 pair + an ephemeral ML-KEM-768 pair
//  2. Sign the whole ClientHello with this device's key
//  3. Send ClientHello
//  4. Receive ServerHello
//  5. Verify that the host's device is valid for the host and signed both halves
//  6. Compute session_key via hybrid X25519+ML-KEM-768 + HKDF
func DoClientHandshake(
	ctx context.Context,
	conn *websocket.Conn,
	roomID string,
	username string,
	eciesPubB64 string, // base64 of our X25519 pubkey for peer-to-peer ECIES
	auth DeviceAuth,
) (shared.HandshakeResult, error) {
	// 1. nonce_client, ephemeral X25519 and ML-KEM-768 pairs
	nonceClient, err := shared.RandomBytes(32)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_nonce", err))
	}
	sessionPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_keygen", err))
	}
	sessionPubBytes := sessionPriv.PublicKey().Bytes()
	mlkemDK, err := mlkem.GenerateKey768()
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_keygen", err))
	}
	mlkemPubBytes := mlkemDK.EncapsulationKey().Bytes()
	Dbg("hs[%s]: room=%s nonce_client=%x… ephemeral keys generated", username, roomID, nonceClient[:4])

	// 2. ClientHello signed by this device
	if auth.Sign == nil || auth.VerifyHost == nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_server_unknown_identity"))
	}
	sig, err := auth.Sign(keymodel.ClientHelloMsg(roomID, nonceClient, sessionPubBytes, mlkemPubBytes, eciesPubB64, username))
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_keygen", err))
	}
	devJSON, _ := json.Marshal(auth.Device)
	sigJSON, _ := json.Marshal(sig)
	var chainJSON json.RawMessage
	if auth.Chain != nil {
		if chain := auth.Chain(); len(chain) > 0 {
			chainJSON, _ = json.Marshal(chain)
		}
	}
	hello := shared.ClientHello{
		Version:     shared.HandshakeVersion,
		RoomID:      roomID,
		NonceClient: nonceClient,
		SessionPub:  sessionPubBytes,
		MLKEMPub:    mlkemPubBytes,
		Username:    username,
		ECIESPub:    eciesPubB64,
		Device:      devJSON,
		Chain:       chainJSON,
		Sig:         sigJSON,
	}

	// 3. send ClientHello
	if err := wsjson.Write(ctx, conn, hello); err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_send_hello", err))
	}
	Dbg("hs[%s]: ClientHello sent", username)

	// 4. receive ServerHello
	var srvHello shared.ServerHello
	if err := wsjson.Read(ctx, conn, &srvHello); err != nil {
		// The server closes BEFORE sending ServerHello for
		// shared.ErrAlreadyConnected, distinguished here from a generic
		// network/read failure: the caller uses a dedicated retry loop.
		var ce websocket.CloseError
		if errors.As(err, &ce) && ce.Code == websocket.StatusPolicyViolation && ce.Reason == string(shared.ErrAlreadyConnected) {
			return shared.HandshakeResult{}, ErrAlreadyConnectedElsewhere
		}
		if errors.As(err, &ce) && ce.Code == websocket.StatusPolicyViolation && ce.Reason == string(shared.ErrNotMember) {
			return shared.HandshakeResult{}, ErrNotRoomMember
		}
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_recv_hello", err))
	}
	Dbg("hs[%s]: ServerHello received", username)

	// 5. the host's device: valid for the host, and its signature
	var hostDev keymodel.DevicePub
	var hostSig keymodel.HybridSig
	if json.Unmarshal(srvHello.Device, &hostDev) != nil || json.Unmarshal(srvHello.Sig, &hostSig) != nil || !hostDev.Valid() {
		return shared.HandshakeResult{}, fmt.Errorf("%s: %w", i18n.T("handshake.err_invalid_sig", errors.New("malformed")), ErrInvalidServerSig)
	}
	if !auth.VerifyHost(hostDev) {
		return shared.HandshakeResult{}, fmt.Errorf("%s: %w", i18n.T("handshake.err_server_unknown_identity"), ErrInvalidServerSig)
	}
	if !hostDev.Verify(keymodel.ServerHelloMsg(roomID, nonceClient, srvHello.NonceServer, sessionPubBytes, srvHello.SessionPub, srvHello.MLKEMCiphertext), hostSig) {
		return shared.HandshakeResult{}, fmt.Errorf("%s: %w", i18n.T("handshake.err_invalid_sig", errors.New("hybrid verify failed")), ErrInvalidServerSig)
	}
	Dbg("hs[%s]: host device %s verified ✓", username, hostDev.ID())

	// 6. X25519 DH + ML-KEM decapsulate + session key
	srvPub, err := ecdh.X25519().NewPublicKey(srvHello.SessionPub)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_server_session", err))
	}
	dhSecret, err := sessionPriv.ECDH(srvPub)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_ecdh", err))
	}
	if len(srvHello.MLKEMCiphertext) != mlkem.CiphertextSize768 {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_server_mlkem_required"))
	}
	mlkemSS, err := mlkemDK.Decapsulate(srvHello.MLKEMCiphertext)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_mlkem_decap", err))
	}
	sessionKey, err := shared.DeriveSessionKey(mlkemSS, dhSecret, nonceClient, srvHello.NonceServer, sessionPubBytes, srvHello.SessionPub)
	if err != nil {
		return shared.HandshakeResult{}, errors.New(i18n.T("handshake.err_session_key", err))
	}
	Dbg("hs[%s]: X25519 DH + ML-KEM-768 + HKDF → session_key ✓", username)

	return shared.HandshakeResult{
		SessionKey:       sessionKey,
		RoomID:           roomID,
		ClientMLKEMDecap: mlkemDK,
		HostDevice:       append([]byte(nil), srvHello.Device...),
	}, nil
}
