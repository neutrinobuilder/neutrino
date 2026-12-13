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

// Package devchan is the channel between sibling devices, carried by
// each device's own hidden service. A connection opens with a mutually
// authenticated handshake:
//
//	client → server  hello:  device_id_c, x25519_c, mlkem_ek_c, nonce_c,
//	                         device keys of the client
//	server → client  reply:  device_id_s, x25519_s, mlkem_ct, nonce_s,
//	                         Ed25519 + ML-DSA-65 signatures over T1
//	client → server  finish: Ed25519 + ML-DSA-65 signatures over T2
//
// T1 = SHA-256(label ‖ hello ‖ reply without signatures), T2 =
// SHA-256(label ‖ T1 ‖ "client"). Both sides check both signatures
// against the file-level device keys in their sibling list; a device
// not in the list, or any failed check, closes the connection without a
// reply. A server may admit a client not in its list (AcceptAdmit) with
// the device keys the hello carries, which the client's finish then
// proves. The session keys come from HKDF-SHA256 over the X25519 and
// ML-KEM-768 shared secrets, salted with both nonces, one key per
// direction. After the handshake every frame is AES-256-GCM with a
// per-direction counter nonce.
package devchan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	transcriptLabel = "neutrino-devchan-v1"
	sessionInfo     = "neutrino-devchan-session-v1"
	nonceSize       = 32
	// MaxFrame bounds one frame on the wire, handshake messages
	// included.
	MaxFrame = 4 << 20
	// HandshakeTimeout bounds the whole handshake on either side.
	HandshakeTimeout = 60 * time.Second
)

// ErrRejected is returned when the peer is not a known sibling or fails
// authentication.
var ErrRejected = errors.New("devchan: peer rejected")

// Self is this device's file-level identity on the channel.
type Self struct {
	DeviceID  []byte
	Priv      ed25519.PrivateKey
	MLDSASeed []byte // mldsa65.SeedSize bytes
}

// Peer is a sibling's public identity, as stored in the sibling list.
type Peer struct {
	DeviceID []byte
	Pub      ed25519.PublicKey
	MLDSAPub []byte
}

// Lookup resolves a DeviceID against the sibling list.
type Lookup func(deviceID []byte) (Peer, bool)

type hello struct {
	DeviceID []byte `json:"device_id"`
	X25519   []byte `json:"x25519"`
	MLKEMEK  []byte `json:"mlkem_ek"`
	Nonce    []byte `json:"nonce"`
	Pub      []byte `json:"pub"`
	MLDSAPub []byte `json:"mldsa_pub"`
}

type reply struct {
	DeviceID []byte `json:"device_id"`
	X25519   []byte `json:"x25519"`
	MLKEMCT  []byte `json:"mlkem_ct"`
	Nonce    []byte `json:"nonce"`
	Sig      []byte `json:"sig,omitempty"`
	SigMLDSA []byte `json:"sig_mldsa,omitempty"`
}

type finish struct {
	Sig      []byte `json:"sig"`
	SigMLDSA []byte `json:"sig_mldsa"`
}

// Session is an authenticated, encrypted connection to a sibling.
type Session struct {
	conn   net.Conn
	peerID []byte
	peer   Peer

	sendMu   sync.Mutex
	sendAEAD cipher.AEAD
	sendCtr  uint64

	recvMu   sync.Mutex
	recvAEAD cipher.AEAD
	recvCtr  uint64
}

// PeerID returns the sibling's DeviceID.
func (s *Session) PeerID() []byte { return append([]byte(nil), s.peerID...) }

// Peer returns the device keys the peer proved in the handshake.
func (s *Session) Peer() Peer { return s.peer }

// SetDeadline sets the deadline of the underlying connection.
func (s *Session) SetDeadline(t time.Time) error { return s.conn.SetDeadline(t) }

// Close closes the underlying connection.
func (s *Session) Close() error { return s.conn.Close() }

// Send encrypts and writes one frame.
func (s *Session) Send(p []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	nonce := counterNonce(s.sendCtr)
	s.sendCtr++
	return writeFrame(s.conn, s.sendAEAD.Seal(nil, nonce, p, nil))
}

// Recv reads and decrypts one frame.
func (s *Session) Recv() ([]byte, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	ct, err := readFrame(s.conn)
	if err != nil {
		return nil, err
	}
	nonce := counterNonce(s.recvCtr)
	s.recvCtr++
	return s.recvAEAD.Open(nil, nonce, ct, nil)
}

// Dial runs the client side of the handshake on conn toward the sibling
// expected, whose identity must match the server's reply.
func Dial(conn net.Conn, self Self, expected Peer) (*Session, error) {
	_ = conn.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer conn.SetDeadline(time.Time{})

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	own, err := selfPeer(self)
	if err != nil {
		return nil, err
	}
	h := hello{DeviceID: self.DeviceID, X25519: xPriv.PublicKey().Bytes(), MLKEMEK: dk.EncapsulationKey().Bytes(), Nonce: randomNonce(),
		Pub: own.Pub, MLDSAPub: own.MLDSAPub}
	helloRaw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(conn, helloRaw); err != nil {
		return nil, err
	}

	replyRaw, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	var r reply
	if err := json.Unmarshal(replyRaw, &r); err != nil {
		return nil, ErrRejected
	}
	if !bytes.Equal(r.DeviceID, expected.DeviceID) || len(r.Nonce) != nonceSize {
		return nil, ErrRejected
	}
	t1, err := transcript1(helloRaw, r)
	if err != nil {
		return nil, err
	}
	if !verifyBoth(expected, t1, r.Sig, r.SigMLDSA) {
		return nil, ErrRejected
	}
	peerX, err := ecdh.X25519().NewPublicKey(r.X25519)
	if err != nil {
		return nil, ErrRejected
	}
	xShared, err := xPriv.ECDH(peerX)
	if err != nil {
		return nil, ErrRejected
	}
	kShared, err := dk.Decapsulate(r.MLKEMCT)
	if err != nil {
		return nil, ErrRejected
	}

	t2 := transcript2(t1)
	sig, sigMLDSA, err := signBoth(self, t2)
	if err != nil {
		return nil, err
	}
	finRaw, err := json.Marshal(finish{Sig: sig, SigMLDSA: sigMLDSA})
	if err != nil {
		return nil, err
	}
	if err := writeFrame(conn, finRaw); err != nil {
		return nil, err
	}
	return newSession(conn, expected, xShared, kShared, h.Nonce, r.Nonce, true)
}

// selfPeer returns the public device keys of self.
func selfPeer(self Self) (Peer, error) {
	if len(self.Priv) != ed25519.PrivateKeySize || len(self.MLDSASeed) != mldsa65.SeedSize {
		return Peer{}, errors.New("devchan: invalid device key")
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], self.MLDSASeed)
	pub, _ := mldsa65.NewKeyFromSeed(&seed)
	raw, err := pub.MarshalBinary()
	if err != nil {
		return Peer{}, err
	}
	return Peer{DeviceID: self.DeviceID, Pub: self.Priv.Public().(ed25519.PublicKey), MLDSAPub: raw}, nil
}

// Accept runs the server side of the handshake on conn. The client's
// DeviceID is resolved through lookup; an unknown device or a failed
// check returns ErrRejected without sending anything further.
func Accept(conn net.Conn, self Self, lookup Lookup) (*Session, error) {
	return AcceptAdmit(conn, self, lookup, nil)
}

// AcceptAdmit is Accept; a client lookup does not resolve is admitted
// with the device keys its hello carries when admit, if not nil,
// accepts them, and its finish must verify under them.
func AcceptAdmit(conn net.Conn, self Self, lookup Lookup, admit func(Peer) bool) (*Session, error) {
	_ = conn.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer conn.SetDeadline(time.Time{})

	helloRaw, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	var h hello
	if err := json.Unmarshal(helloRaw, &h); err != nil || len(h.Nonce) != nonceSize {
		return nil, ErrRejected
	}
	peer, ok := lookup(h.DeviceID)
	if !ok {
		peer = Peer{DeviceID: h.DeviceID, Pub: h.Pub, MLDSAPub: h.MLDSAPub}
		if admit == nil || len(h.DeviceID) == 0 || len(h.Pub) != ed25519.PublicKeySize || !admit(peer) {
			return nil, ErrRejected
		}
	}
	peerX, err := ecdh.X25519().NewPublicKey(h.X25519)
	if err != nil {
		return nil, ErrRejected
	}
	ek, err := mlkem.NewEncapsulationKey768(h.MLKEMEK)
	if err != nil {
		return nil, ErrRejected
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := xPriv.ECDH(peerX)
	if err != nil {
		return nil, ErrRejected
	}
	kShared, ct := ek.Encapsulate()

	r := reply{DeviceID: self.DeviceID, X25519: xPriv.PublicKey().Bytes(), MLKEMCT: ct, Nonce: randomNonce()}
	t1, err := transcript1(helloRaw, r)
	if err != nil {
		return nil, err
	}
	if r.Sig, r.SigMLDSA, err = signBoth(self, t1); err != nil {
		return nil, err
	}
	replyRaw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(conn, replyRaw); err != nil {
		return nil, err
	}

	finRaw, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	var f finish
	if err := json.Unmarshal(finRaw, &f); err != nil {
		return nil, ErrRejected
	}
	if !verifyBoth(peer, transcript2(t1), f.Sig, f.SigMLDSA) {
		return nil, ErrRejected
	}
	return newSession(conn, peer, xShared, kShared, h.Nonce, r.Nonce, false)
}

func transcript1(helloRaw []byte, r reply) ([]byte, error) {
	r.Sig, r.SigMLDSA = nil, nil
	replyRaw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(transcriptLabel))
	writeLen(h, helloRaw)
	writeLen(h, replyRaw)
	return h.Sum(nil), nil
}

func transcript2(t1 []byte) []byte {
	h := sha256.New()
	h.Write([]byte(transcriptLabel))
	h.Write(t1)
	h.Write([]byte("client"))
	return h.Sum(nil)
}

func writeLen(w io.Writer, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	w.Write(n[:])
	w.Write(b)
}

// Sign returns self's Ed25519 and ML-DSA-65 device-key signatures of
// msg.
func Sign(self Self, msg []byte) (sig, sigMLDSA []byte, err error) {
	return signBoth(self, msg)
}

// Verify reports whether sig and sigMLDSA both sign msg under p's device
// keys.
func Verify(p Peer, msg, sig, sigMLDSA []byte) bool {
	return verifyBoth(p, msg, sig, sigMLDSA)
}

func signBoth(self Self, msg []byte) (sig, sigMLDSA []byte, err error) {
	if len(self.Priv) != ed25519.PrivateKeySize || len(self.MLDSASeed) != mldsa65.SeedSize {
		return nil, nil, errors.New("devchan: invalid device key")
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], self.MLDSASeed)
	_, mldsaPriv := mldsa65.NewKeyFromSeed(&seed)
	sigMLDSA = make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mldsaPriv, msg, nil, true, sigMLDSA); err != nil {
		return nil, nil, err
	}
	return ed25519.Sign(self.Priv, msg), sigMLDSA, nil
}

func verifyBoth(p Peer, msg, sig, sigMLDSA []byte) bool {
	if len(p.Pub) != ed25519.PublicKeySize || !ed25519.Verify(p.Pub, msg, sig) {
		return false
	}
	pub, err := mldsa65.Scheme().UnmarshalBinaryPublicKey(p.MLDSAPub)
	if err != nil {
		return false
	}
	return mldsa65.Verify(pub.(*mldsa65.PublicKey), msg, nil, sigMLDSA)
}

func newSession(conn net.Conn, peer Peer, xShared, kShared, nonceC, nonceS []byte, client bool) (*Session, error) {
	secret := append(append([]byte(nil), xShared...), kShared...)
	salt := append(append([]byte(nil), nonceC...), nonceS...)
	keys, err := hkdf.Key(sha256.New, secret, salt, sessionInfo, 64)
	if err != nil {
		return nil, err
	}
	c2s, err := newAEAD(keys[:32])
	if err != nil {
		return nil, err
	}
	s2c, err := newAEAD(keys[32:])
	if err != nil {
		return nil, err
	}
	s := &Session{conn: conn, peerID: append([]byte(nil), peer.DeviceID...), peer: peer}
	if client {
		s.sendAEAD, s.recvAEAD = c2s, s2c
	} else {
		s.sendAEAD, s.recvAEAD = s2c, c2s
	}
	return s, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func counterNonce(ctr uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

func randomNonce() []byte {
	n := make([]byte, nonceSize)
	_, _ = rand.Read(n)
	return n
}

func writeFrame(w io.Writer, p []byte) error {
	if len(p) > MaxFrame {
		return errors.New("devchan: frame too large")
	}
	buf := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(p)))
	copy(buf[4:], p)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxFrame {
		return nil, errors.New("devchan: frame too large")
	}
	p := make([]byte, size)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	return p, nil
}
