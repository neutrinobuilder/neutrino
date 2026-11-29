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
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"

	"neutrino/internal/i18n"
)

// Encrypt encrypts plaintext with AES-GCM. Returns base64(nonce+ciphertext).
// aad is authenticated additional data bound into the GCM tag (nil = no AAD).
// Pass a big-endian uint64 sequence number as aad for sequenced message streams.
func Encrypt(key, plaintext, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, aad)
	return base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts a base64(nonce+ciphertext) produced by Encrypt.
// aad must match exactly what was passed to Encrypt; any mismatch causes authentication failure.
func Decrypt(key []byte, encoded string, aad []byte) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return nil, errors.New(i18n.T("shared.err_ciphertext_short"))
	}
	return gcm.Open(nil, data[:ns], data[ns:], aad)
}

// HybridECIESEncrypt encrypts plaintext for a recipient by combining an
// ephemeral X25519 ECDH with an ML-KEM-768
// encapsulation toward their encapsulation key, used for peer-to-peer
// delivery of sender_key.
// No second X25519/ML-KEM key pair to generate here: recipientPub and
// recipientMLKEMPub are the ones already exchanged in the handshake
// (ClientHello.ECIESPub/MLKEMPub, relayed to other members via
// wsUserJoined/userInfo, see HandshakeResult.PeerMLKEMPub). Safe by
// construction: an ML-KEM encapsulation key can receive Encapsulate() from
// many different parties (server for the handshake, N peers for the
// sender_key) with no loss of security, unlike a DH nonce, that's the
// whole point of a KEM.
// Wire format: base64(ephPub[32] ‖ mlkemCiphertext[1088] ‖ nonce[12] ‖ ciphertext ‖ tag[16])
func HybridECIESEncrypt(recipientPub *ecdh.PublicKey, recipientMLKEMPub *mlkem.EncapsulationKey768, plaintext []byte) (string, error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	dhSecret, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return "", err
	}
	mlkemSS, mlkemCiphertext := recipientMLKEMPub.Encapsulate()
	channelKey, err := hybridECIESChannelKey(mlkemSS, dhSecret, ephPriv.PublicKey().Bytes(), recipientPub.Bytes())
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(channelKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, nil)
	payload := make([]byte, 0, 32+len(mlkemCiphertext)+len(ct))
	payload = append(payload, ephPriv.PublicKey().Bytes()...)
	payload = append(payload, mlkemCiphertext...)
	payload = append(payload, ct...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// HybridECIESDecrypt decrypts a payload produced by HybridECIESEncrypt.
func HybridECIESDecrypt(myPriv *ecdh.PrivateKey, myMLKEMPriv *mlkem.DecapsulationKey768, payloadB64 string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_decode", err))
	}
	const headerLen = 32 + mlkem.CiphertextSize768
	if len(data) < headerLen {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_payload_short"))
	}
	ephPubBytes := data[:32]
	mlkemCiphertext := data[32:headerLen]
	ct := data[headerLen:]
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_ephemeral_key", err))
	}
	dhSecret, err := myPriv.ECDH(ephPub)
	if err != nil {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_ecdh", err))
	}
	mlkemSS, err := myMLKEMPriv.Decapsulate(mlkemCiphertext)
	if err != nil {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_mlkem_decap", err))
	}
	channelKey, err := hybridECIESChannelKey(mlkemSS, dhSecret, ephPubBytes, myPriv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(channelKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns {
		return nil, errors.New(i18n.T("shared.err_hybrid_ecies_ciphertext_short"))
	}
	return gcm.Open(nil, ct[:ns], ct[ns:], nil)
}

// hybridECIESChannelKey derives the channel key from the combined secret
// mlkemSS‖dhSecret, same order and reasoning as DeriveSessionKey: ML-KEM
// (FIPS 203) precedes X25519 (not FIPS-approved), per NIST SP 800-56Cr2 §2.
func hybridECIESChannelKey(mlkemSS, dhSecret, ephPub, recipientPub []byte) ([]byte, error) {
	combined := make([]byte, 0, len(mlkemSS)+len(dhSecret))
	combined = append(combined, mlkemSS...)
	combined = append(combined, dhSecret...)
	info := append(append([]byte("neutrino-ecies-x25519-mlkem768-v1:"), ephPub...), recipientPub...)
	r := hkdf.New(sha256.New, combined, nil, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// ── Handshake, cryptographic primitives ─────────────────────────────────────

// DeriveSessionKey derives the 32-byte session key from the full transcript:
//
//	transcript  = nonceClient || nonceServer || sessionPubClient || sessionPubServer
//	combined_ss = mlkemSS || dhSecret
//	session_key = HKDF-SHA256(combined_ss, transcript, "neutrino-session-x25519-mlkem768-v1")
//
// Including both session pubs in the salt cryptographically ties the key to
// the connection's specific endpoints, preventing relay/key-confusion
// attacks.
//
// combined_ss: ML-KEM-768 first, then X25519, same order as the TLS 1.3
// X25519MLKEM768 hybrid group (draft-ietf-tls-ecdhe-mlkem), in turn mandated
// by NIST SP 800-56Cr2 §2 (the first FIPS-approved algorithm's secret
// precedes the non-approved one; X25519 is not FIPS-approved, ML-KEM is).
func DeriveSessionKey(mlkemSS, dhSecret, nonceClient, nonceServer, sessionPubClient, sessionPubServer []byte) ([]byte, error) {
	combined := make([]byte, 0, len(mlkemSS)+len(dhSecret))
	combined = append(combined, mlkemSS...)
	combined = append(combined, dhSecret...)

	transcript := make([]byte, 0, len(nonceClient)+len(nonceServer)+len(sessionPubClient)+len(sessionPubServer))
	transcript = append(transcript, nonceClient...)
	transcript = append(transcript, nonceServer...)
	transcript = append(transcript, sessionPubClient...)
	transcript = append(transcript, sessionPubServer...)
	r := hkdf.New(sha256.New, combined, transcript, []byte("neutrino-session-x25519-mlkem768-v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// ── Tor hidden service ───────────────────────────────────────────────────────

// OnionAddressFromPub computes the Tor v3 .onion hostname from an Ed25519 public key.
// Useful when only the contact's public key is known.
func OnionAddressFromPub(pub ed25519.PublicKey) string {
	h := sha3.New256()
	h.Write([]byte(".onion checksum"))
	h.Write(pub)
	h.Write([]byte{0x03})
	checksum := h.Sum(nil)[:2]
	payload := make([]byte, 35)
	copy(payload[:32], pub)
	copy(payload[32:34], checksum)
	payload[34] = 0x03
	return strings.ToLower(base32.StdEncoding.EncodeToString(payload)) + ".onion"
}

// ── Knock ────────────────────────────────────────────────────────────────────

// MemberInfo describes a member in a group invite.
type MemberInfo struct {
	Username    string `json:"username"`
	IdentityPub []byte `json:"identity_pub"` // Ed25519 pubkey (32 bytes)
}

// DangerNotice is a member of a room reported in danger by another
// member: its identity key, and whether it hosts the room.
type DangerNotice struct {
	IdentityPub []byte `json:"identity_pub"`
	Host        bool   `json:"host,omitempty"`
}

// KnockPayload is the encrypted content of a knock, a group invite, a
// public key update, or an update ack. Encrypted with ECIES using the
// recipient's Ed25519 public key.
//
// Type selects the knock's purpose. Among them:
//   - ""                → knock/invite (GroupID populated)
//   - "probe_ping"      → periodic reachability ping, answered with "probe_ack"
//
// The other types (root_rotate, graph_news,
// device_sync, contact_tombstone, probe_ping, wake, ...) each carry their own payload
// field; most have an "_ack" counterpart confirming receipt.
//
// Empty GroupID and Members (with Type "") = a private two-party knock; populated = group invite.
type KnockPayload struct {
	Type            string `json:"type,omitempty"`
	FromUsername    string `json:"from_username"`
	FromIdentityPub []byte `json:"from_identity_pub"` // new/current Ed25519 pubkey
	FromAddr        string `json:"from_addr,omitempty"`
	// Now, in a probe_ack, is the sender's clock in Unix seconds UTC: the
	// device that probed compares it with its own (Keystore.NoteClock).
	Now     int64  `json:"now,omitempty"`
	GroupID string `json:"group_id,omitempty"`
	// Danger, in a "member_danger" knock, is the member of room GroupID
	// the sender reports in danger, sent to every other member's device
	// directly, never through the room's host.
	Danger  *DangerNotice `json:"danger,omitempty"`
	Members []MemberInfo  `json:"members,omitempty"`
	// MLKEMPub is the sender's current durable ML-KEM-768 encapsulation
	// key (1184 bytes), lets the recipient reply in hybrid form. Empty
	// when the sender has no ML-KEM key: knocks toward them stay classic
	// until a later rotation or a new QR carries one.
	MLKEMPub []byte `json:"mlkem_pub,omitempty"`

	// DevicePub/DeviceSig co-sign the knock with the sender's identity device
	// key (see keystore.Keystore.DevicePriv/DevicePub)
	// verified and shown (TOFU on Contact.KnownDevicePub), never
	// blocking. Unlike chat messages (where the device's public key travels
	// inside the ciphertext, see sealedMsg.DP), here the whole KnockPayload
	// is already inside the knock's encrypted envelope: no bootstrap
	// problem, DevicePub and the signature arrive together. NOT the same
	// field as TargetDeviceID (device_sync), that one
	// identifies the TARGET device (16 random bytes, Keystore.DeviceID),
	// this one the KEY that signs it (32 bytes Ed25519).
	DevicePub []byte `json:"device_pub,omitempty"`
	DeviceSig []byte `json:"device_sig,omitempty"`

	// TargetDeviceID is the sibling device a "device_sync" or
	// "device_sync_ack" is meant for (Keystore.DeviceID).
	TargetDeviceID []byte `json:"target_device_id,omitempty"`

	// DeviceSync carries the my-device→my-device channel, Type
	// "device_sync" (request, addressed via Keystore.SiblingAddress,
	// never through a contact) /
	// "device_sync_ack" (confirmation, same DeviceSync echoed or nil
	// depending on content, see DeviceSyncPayload).
	DeviceSync *DeviceSyncPayload `json:"device_sync,omitempty"`

	// ContactTombstone carries the contact-deletion reconciliation
	// protocol between sibling devices, Type "contact_tombstone"
	// (Rows populated: JSON-marshaled tombstone rows for a contact the
	// sender just received as live but already knows deleted) /
	// "contact_tombstone_ack" (Acked populated: JSON-marshaled list of
	// IdentityPubs the recipient of Rows has adopted). See
	// ContactTombstonePayload.
	ContactTombstone *ContactTombstonePayload `json:"contact_tombstone,omitempty"`
}

// ContactTombstonePayload is KnockPayload.ContactTombstone's content,
// Rows and Acked are both JSON-marshaled byte blobs rather than typed
// values because this package never imports internal/keystore (the
// Go type for a tombstone row lives there): the caller marshals/
// unmarshals them.
type ContactTombstonePayload struct {
	Rows  []byte `json:"rows,omitempty"`
	Acked []byte `json:"acked,omitempty"`
}

// mldsaSign/mldsaVerify are internal helpers shared by every parallel
// ML-DSA-65 signature in this package, avoid repeating the
// buffer-allocation boilerplate required by mldsa65.SignTo at every call
// site.
// randomized=true ("hedged" signature, FIPS 204's default recommendation),
// no context string (ctx=nil), no extra domain separation needed beyond the
// prefix already present in every *Msg.
func mldsaSign(priv *mldsa65.PrivateKey, msg []byte) []byte {
	sig := make([]byte, mldsa65.SignatureSize)
	// The only possible error from SignTo is a wrong-length buffer
	// (impossible here, explicitly sized above), ignored to keep the same
	// "returns []byte" shape as the Ed25519 signatures already used in this
	// file (SignRootRotation, etc.).
	_ = mldsa65.SignTo(priv, msg, nil, true, sig)
	return sig
}

func mldsaVerify(pub *mldsa65.PublicKey, msg, sig []byte) bool {
	return mldsa65.Verify(pub, msg, nil, sig)
}

// mldsaPrivFromSeed/mldsaPubFromBytes derive a complete ML-DSA-65 key from,
// respectively, a raw seed (32 bytes, as stored in the keystore) or a
// packed public key, nil on absent/malformed input, never a panic. Used by every ML-DSA
// signer and verifier in this package, whose callers always hold raw
// bytes.
func mldsaPrivFromSeed(seed []byte) *mldsa65.PrivateKey {
	if len(seed) != mldsa65.SeedSize {
		return nil
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	_, priv := mldsa65.NewKeyFromSeed(&s)
	return priv
}

func mldsaPubFromBytes(b []byte) *mldsa65.PublicKey {
	if len(b) == 0 {
		return nil
	}
	pub, err := mldsa65.Scheme().UnmarshalBinaryPublicKey(b)
	if err != nil {
		return nil
	}
	p, _ := pub.(*mldsa65.PublicKey)
	return p
}

// RootRotationMsg is the signed message handing a new identity key to the
// other devices of the identity, signed with the key it replaces.
// Separate signing domain ("root_rotate:"); ts is included in the signed
// message, so it cannot be rewritten on a captured blob.
// msg = "root_rotate:" ‖ username ‖ ":" ‖ ts ‖ ":" ‖ newIdentityPub
func RootRotationMsg(newIdentityPub ed25519.PublicKey, username string, ts string) []byte {
	return append([]byte("root_rotate:"+username+":"+ts+":"), newIdentityPub...)
}

// SignRootRotation signs RootRotationMsg with the identity key being
// replaced (Ed25519), for the devices of the identity the new one is
// handed to.
func SignRootRotation(certifyingPriv ed25519.PrivateKey, newIdentityPub ed25519.PublicKey, username string, ts string) []byte {
	return ed25519.Sign(certifyingPriv, RootRotationMsg(newIdentityPub, username, ts))
}

// VerifyRootRotation verifies SignRootRotation with the identity key
// being replaced. A replay is prevented by the blob it travels in, bound
// to the emitting device and its counter.
func VerifyRootRotation(certifyingPub, newIdentityPub ed25519.PublicKey, username string, ts string, sig []byte) bool {
	if len(certifyingPub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(certifyingPub, RootRotationMsg(newIdentityPub, username, ts), sig)
}

// SignRootRotationMLDSA/VerifyRootRotationMLDSA, parallel ML-DSA-65
// counterpart of SignRootRotation/VerifyRootRotation, never blocking if
// absent.
func SignRootRotationMLDSA(certifyingMLDSASeed []byte, newIdentityPub ed25519.PublicKey, username string, ts string) []byte {
	priv := mldsaPrivFromSeed(certifyingMLDSASeed)
	if priv == nil {
		return nil
	}
	return mldsaSign(priv, RootRotationMsg(newIdentityPub, username, ts))
}

func VerifyRootRotationMLDSA(certifyingMLDSAPubBytes []byte, newIdentityPub ed25519.PublicKey, username string, ts string, sig []byte) bool {
	if len(sig) == 0 {
		return false
	}
	pub := mldsaPubFromBytes(certifyingMLDSAPubBytes)
	if pub == nil {
		return false
	}
	return mldsaVerify(pub, RootRotationMsg(newIdentityPub, username, ts), sig)
}

// FileOfferEnvelope carries, for ONE single file_offer recipient, the
// meta_blob sealed to that recipient's device ({file_name, file_size,
// file_key}, file_key is the symmetric AES-256-GCM key that encrypts the
// file content once for everyone). A file_offer with N recipients carries
// N of these, never a shared envelope. Carries no signature: the sender's
// device signed the announcement (file_announce), checked BEFORE this
// frame is even sent.
type FileOfferEnvelope struct {
	MetaBlob string `json:"meta_blob"`
}

// Ed25519PubToX25519 converts an Ed25519 public key into the corresponding
// X25519 one via the Edwards→Montgomery birational map: u = (1+y)/(1−y) mod p.
func Ed25519PubToX25519(edPub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(edPub) != 32 {
		return nil, errors.New(i18n.T("shared.err_ed25519pub_key_len"))
	}
	yLE := make([]byte, 32)
	copy(yLE, edPub)
	yLE[31] &= 0x7f // strip the sign bit

	// little-endian → big-endian for big.Int
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		yLE[i], yLE[j] = yLE[j], yLE[i]
	}
	y := new(big.Int).SetBytes(yLE)

	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	one := big.NewInt(1)

	num := new(big.Int).Add(one, y)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, p)
	denInv := new(big.Int).ModInverse(den, p)
	if denInv == nil {
		return nil, errors.New(i18n.T("shared.err_ed25519pub_singular"))
	}
	u := new(big.Int).Mul(num, denInv)
	u.Mod(u, p)

	// big-endian → little-endian 32 bytes
	uBE := u.Bytes()
	out := make([]byte, 32)
	for i, b := range uBE {
		out[len(uBE)-1-i] = b
	}
	return ecdh.X25519().NewPublicKey(out)
}

// Ed25519PrivToX25519 derives the X25519 private key from the Ed25519 seed (RFC 8032 §5.1.5).
func Ed25519PrivToX25519(edPriv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(edPriv) != 64 {
		return nil, errors.New(i18n.T("shared.err_ed25519priv_key_len"))
	}
	h := sha512.Sum512(edPriv[:32])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

// ErrKnockUnknown marks a knock from no known device: dropped by the tag
// filter, or from a device that is not valid.
var ErrKnockUnknown = errors.New("knock from no known device")

// KnockEnvelope is the plaintext JSON body of a POST /knock: Tag lets the
// receiving device discard a knock from no known device before decrypting
// Payload, sealed to that device (keymodel.SealKnock).
type KnockEnvelope struct {
	Tag     []byte `json:"tag"`
	Payload string `json:"payload"`
}

// DeviceSyncPath is the endpoint for knocks between devices of the same
// identity (device_sync, device_sync_ack, contact_tombstone), whose
// payload can carry the whole address book, too large for POST /knock.
// The sender puts the envelope's tag, base64-encoded, in the
// DeviceSyncTagHeader header, so the receiver checks it is its own
// identity before reading the body.
const (
	DeviceSyncPath      = "/device-sync"
	DeviceSyncTagHeader = "X-Neutrino-Tag"
)

// ── Symmetric HMAC ratchet (chain key) ───────────────────────────────────────

// DeriveKeyID returns an 8-character hex identifier derived from senderKey.
// Stable for the lifetime of a senderKey rotation; changes with each new senderKey.
// Used by receivers to look up the correct ratchet chain without revealing sender identity.
func DeriveKeyID(senderKey []byte) string {
	mac := hmac.New(sha256.New, senderKey)
	mac.Write([]byte("neutrino-key-id-v1"))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:4])
}

// InitChainKey derives the initial 32-byte chain key from a sender key via HKDF.
// Called once each time a new sender_key is received; the chain is then advanced
// per-message with DeriveChainStep.
func InitChainKey(senderKey []byte) []byte {
	r := hkdf.New(sha256.New, senderKey, nil, []byte("neutrino-chain-v1"))
	key := make([]byte, 32)
	io.ReadFull(r, key) //nolint:errcheck // fixed-size read from HKDF cannot fail
	return key
}

// safetyAlphabet is the base62 alphabet used for the safety code.
const safetyAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// SafetyCode derives a 40-character base62 safety code from two Ed25519 identity keys.
// The keys are sorted before hashing so both parties independently compute the same code.
// Returns the code as 5 space-separated groups of 8 base62 characters, to be
// compared in full out of band (never sampled): with 62 symbols and 40
// characters, the probability of two different keys producing the same code
// is negligible.
func SafetyCode(a, b ed25519.PublicKey) string {
	if string(a) > string(b) {
		a, b = b, a
	}
	h := sha256.New()
	h.Write(a)
	h.Write(b)
	seed := h.Sum(nil)
	// HKDF expands the seed to 40 bytes, one byte per output character.
	r := hkdf.New(sha256.New, seed, nil, []byte("neutrino-safety-b62-v1"))
	out := make([]byte, 40)
	_, _ = io.ReadFull(r, out)
	chars := make([]byte, 40)
	for i, v := range out {
		chars[i] = safetyAlphabet[int(v)%62] // bias < 0.4 %, negligible
	}
	s := string(chars)
	return s[:8] + " " + s[8:16] + " " + s[16:24] + " " + s[24:32] + " " + s[32:]
}

// DeriveChainStep advances the symmetric ratchet by one step.
// msgKey is used to encrypt/decrypt exactly one message and must be zeroed after use.
// nextChainKey replaces chainKey in the ratchet state, the step is one-way; past keys
// cannot be rederived from nextChainKey.
func DeriveChainStep(chainKey []byte) (msgKey, nextChainKey []byte) {
	mac := hmac.New(sha256.New, chainKey)
	mac.Write([]byte{0x01})
	msgKey = mac.Sum(nil)
	mac2 := hmac.New(sha256.New, chainKey)
	mac2.Write([]byte{0x02})
	nextChainKey = mac2.Sum(nil)
	return
}

// DeriveChainStepDH advances the ratchet like DeriveChainStep, but mixes an
// additional DH secret into the next step, gives post-compromise security
// beyond plain forward secrecy: whoever steals chainKey can't compute
// nextChainKey without also knowing dhShared. dhShared is generically
// []byte to stay algorithm-agnostic (X25519, or a post-quantum hybrid
// with no change to this function). Used
// only for two-member rooms (see Client.ratchetDH), groups stay on
// DeriveChainStep.
func DeriveChainStepDH(chainKey, dhShared []byte) (msgKey, nextChainKey []byte) {
	mac := hmac.New(sha256.New, chainKey)
	mac.Write([]byte{0x01})
	msgKey = mac.Sum(nil) // identical to DeriveChainStep, doesn't depend on the DH
	mac2 := hmac.New(sha256.New, chainKey)
	mac2.Write(dhShared)
	mac2.Write([]byte{0x02})
	nextChainKey = mac2.Sum(nil)
	return
}

// HybridRatchetSecret is the secret a hybrid DH step mixes into the chain
// (DeriveChainStepDH): the X25519 agreement followed by the ML-KEM-768
// shared key, so the step stays secret as long as either holds.
func HybridRatchetSecret(dhShared, kemShared []byte) []byte {
	out := make([]byte, 0, len(dhShared)+len(kemShared))
	out = append(out, dhShared...)
	return append(out, kemShared...)
}

// EphID identifies an ephemeral X25519 pubkey with 8 hex characters
// (truncated SHA-256). Not a secret (the pubkey is already public), only
// used by the receiver to know which of their retired keys
// (Client.outEphRing) to use in the DH mix, without having to try them by
// trial and error.
func EphID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:4])
}
