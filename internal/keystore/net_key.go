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

package keystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"neutrino/internal/i18n"
)

// ErrNetPassword is returned when a device network password does not
// open this device's network key.
var ErrNetPassword = errors.New("device network password rejected")

// netKeyPlainLen is the plaintext length of a sealed network key: the
// Ed25519 private key followed by the ML-DSA-65 seed.
const netKeyPlainLen = ed25519.PrivateKeySize + mldsa65.SeedSize

// NetSigner is this device's network key, opened with its device
// network password. It signs every action that removes a device from
// the sibling network (detach, remote_nuke and its alert) and every
// sibling entry this device admits.
type NetSigner struct {
	Priv  ed25519.PrivateKey
	MLDSA *mldsa65.PrivateKey
}

// Sign returns the Ed25519 and ML-DSA-65 signatures of msg.
func (s NetSigner) Sign(msg []byte) (sig, sigMLDSA []byte, err error) {
	sig = ed25519.Sign(s.Priv, msg)
	sigMLDSA = make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.MLDSA, msg, nil, false, sigMLDSA); err != nil {
		return nil, nil, err
	}
	return sig, sigMLDSA, nil
}

// verifyNetSig reports whether sig and sigMLDSA both sign msg under the
// network public keys pub and mldsaPub.
func verifyNetSig(pub, mldsaPub, msg, sig, sigMLDSA []byte) bool {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return false
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(mldsaPub) != nil {
		return false
	}
	return mldsa65.Verify(&pk, msg, nil, sigMLDSA)
}

// sealNetKey generates a network key and seals it under
// Argon2id(password): fills d's NetKey* fields and its public halves.
func (d *DeviceSection) sealNetKey(password string) error {
	if password == "" {
		return errors.New(i18n.T("keystore.err_net_password_empty"))
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	seed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return errors.New(i18n.T("keystore.err_gen_mldsa_key", err))
	}
	plain := append(append([]byte(nil), priv...), seed...)
	if err := d.wrapNetKey(password, plain); err != nil {
		return err
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	mldsaPub, _ := mldsa65.NewKeyFromSeed(&s)
	mldsaPubBytes, err := mldsaPub.MarshalBinary()
	if err != nil {
		return errors.New(i18n.T("keystore.err_marshal", err))
	}
	d.NetPub = []byte(priv.Public().(ed25519.PublicKey))
	d.NetMLDSAPub = mldsaPubBytes
	return nil
}

// wrapNetKey seals plain, the network key, under a key derived from
// password with a fresh salt.
func (d *DeviceSection) wrapNetKey(password string, plain []byte) error {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return errors.New(i18n.T("keystore.err_slot_random", err))
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return errors.New(i18n.T("keystore.err_nonce", err))
	}
	ct, err := aesgcmEncrypt(deriveKey([]byte(password), salt), nonce, plain)
	if err != nil {
		return err
	}
	d.NetKeySalt, d.NetKeyNonce, d.NetKeySealed = salt, nonce, ct
	return nil
}

// netKeyPlain opens the sealed network key with password.
func (d DeviceSection) netKeyPlain(password string) ([]byte, error) {
	if len(d.NetKeySealed) == 0 {
		return nil, errors.New(i18n.T("keystore.err_net_key_missing"))
	}
	plain, err := aesgcmDecrypt(deriveKey([]byte(password), d.NetKeySalt), d.NetKeyNonce, d.NetKeySealed)
	if err != nil || len(plain) != netKeyPlainLen {
		return nil, ErrNetPassword
	}
	return plain, nil
}

// netSigner opens this device's network key with password.
func (d DeviceSection) netSigner(password string) (NetSigner, error) {
	plain, err := d.netKeyPlain(password)
	if err != nil {
		return NetSigner{}, err
	}
	priv := ed25519.PrivateKey(append([]byte(nil), plain[:ed25519.PrivateKeySize]...))
	var s [mldsa65.SeedSize]byte
	copy(s[:], plain[ed25519.PrivateKeySize:])
	_, mldsaPriv := mldsa65.NewKeyFromSeed(&s)
	return NetSigner{Priv: priv, MLDSA: mldsaPriv}, nil
}

// NetSigner opens this device's network key with password. ok is false
// for a duress session.
func (u *UnlockedSlot) NetSigner(password string) (NetSigner, error) {
	d, ok := u.Devices()
	if !ok {
		return NetSigner{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return d.netSigner(password)
}

// ChangeNetPassword seals this device's network key again under
// newPassword, after opening it with oldPassword. The key itself, and so
// its public halves in the sibling entries, never changes. newPassword
// must differ from the session's file and identity passwords.
func (u *UnlockedSlot) ChangeNetPassword(path, oldPassword, newPassword string) error {
	if newPassword == "" {
		return errors.New(i18n.T("keystore.err_net_password_empty"))
	}
	if newPassword == u.PasswordFile || newPassword == u.PasswordIdentity {
		return errors.New(i18n.T("keystore.err_net_password_reused"))
	}
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		plain, err := d.netKeyPlain(oldPassword)
		if err != nil {
			return false, err
		}
		return true, d.wrapNetKey(newPassword, plain)
	})
}

// Endorsement admits a sibling entry into the network: SignerID is the
// sibling that signed it with its network key (Sig, SigMLDSA). With
// Invite set, the entry is signed instead by the invitation carried in a
// backup of SignerID, and Invite holds that invitation's public halves
// and SignerID's signature over them.
type Endorsement struct {
	SignerID []byte      `json:"signer_id"`
	Sig      []byte      `json:"sig"`
	SigMLDSA []byte      `json:"sig_mldsa"`
	Invite   *InviteCert `json:"invite,omitempty"`
}

// InviteCert is the public part of an invitation: Pub and MLDSAPub sign
// the entries of the devices born from the backup that carries it, up
// to Count of them; IssuerSig and IssuerSigMLDSA are the issuer's
// network-key signatures over them (inviteMsg).
type InviteCert struct {
	Pub            []byte `json:"pub"`
	MLDSAPub       []byte `json:"mldsa_pub"`
	Count          int    `json:"count"`
	IssuerSig      []byte `json:"issuer_sig"`
	IssuerSigMLDSA []byte `json:"issuer_sig_mldsa"`
}

// Invite is an invitation as carried in a backup: its certificate and
// the private halves of its keys.
type Invite struct {
	IssuerID  []byte     `json:"issuer_id"`
	Cert      InviteCert `json:"cert"`
	Priv      []byte     `json:"priv"`
	MLDSASeed []byte     `json:"mldsa_seed"`
}

func appendField(msg, f []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(f)))
	return append(append(msg, n[:]...), f...)
}

// entryMsg is the message an endorsement signs: the fields of e that
// never change for a device.
func entryMsg(e SiblingEntry) []byte {
	msg := []byte("neutrino-sibling-entry-v1")
	for _, f := range [][]byte{e.DeviceID, e.DevicePub, e.DeviceMLKEMPub, e.DeviceMLDSAPub, e.DuressPub, e.NetPub, e.NetMLDSAPub} {
		msg = appendField(msg, f)
	}
	return msg
}

// inviteMsg is the message the issuer of an invitation signs.
func inviteMsg(issuerID []byte, c InviteCert) []byte {
	msg := []byte("neutrino-invite-v1")
	for _, f := range [][]byte{issuerID, c.Pub, c.MLDSAPub} {
		msg = appendField(msg, f)
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(c.Count))
	return append(msg, n[:]...)
}

// endorse returns s's endorsement of e by signerID.
func endorse(s NetSigner, signerID []byte, e SiblingEntry) (Endorsement, error) {
	sig, sigMLDSA, err := s.Sign(entryMsg(e))
	if err != nil {
		return Endorsement{}, err
	}
	return Endorsement{SignerID: append([]byte(nil), signerID...), Sig: sig, SigMLDSA: sigMLDSA}, nil
}

// NewInvite creates an invitation for count devices, signed by this
// device's network key opened with password, to carry in a backup.
func (u *UnlockedSlot) NewInvite(password string, count int) (Invite, error) {
	if count < 1 {
		return Invite{}, errors.New(i18n.T("keystore.err_invite_count"))
	}
	d, ok := u.Devices()
	if !ok {
		return Invite{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	signer, err := d.netSigner(password)
	if err != nil {
		return Invite{}, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	seed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_gen_mldsa_key", err))
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	mldsaPub, _ := mldsa65.NewKeyFromSeed(&s)
	mldsaPubBytes, err := mldsaPub.MarshalBinary()
	if err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_marshal", err))
	}
	cert := InviteCert{Pub: []byte(priv.Public().(ed25519.PublicKey)), MLDSAPub: mldsaPubBytes, Count: count}
	if cert.IssuerSig, cert.IssuerSigMLDSA, err = signer.Sign(inviteMsg(d.DeviceID, cert)); err != nil {
		return Invite{}, err
	}
	return Invite{IssuerID: append([]byte(nil), d.DeviceID...), Cert: cert, Priv: []byte(priv), MLDSASeed: seed}, nil
}

// signer returns the invitation's keys as a NetSigner.
func (iv Invite) signer() (NetSigner, bool) {
	if len(iv.Priv) != ed25519.PrivateKeySize || len(iv.MLDSASeed) != mldsa65.SeedSize {
		return NetSigner{}, false
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], iv.MLDSASeed)
	_, mldsaPriv := mldsa65.NewKeyFromSeed(&s)
	return NetSigner{Priv: ed25519.PrivateKey(iv.Priv), MLDSA: mldsaPriv}, true
}

// netKeysOf returns the network public keys of device id: this device's
// own or a sibling's.
func (d DeviceSection) netKeysOf(id []byte) (pub, mldsaPub []byte, ok bool) {
	if bytes.Equal(id, d.DeviceID) {
		return d.NetPub, d.NetMLDSAPub, len(d.NetPub) > 0
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return s.NetPub, s.NetMLDSAPub, len(s.NetPub) > 0
		}
	}
	return nil, nil, false
}

// validEndorsement reports whether en admits e on this device: signed
// with the network key of a device this one already knows, or by an
// invitation such a device issued, still within its count.
func (d DeviceSection) validEndorsement(e SiblingEntry, en Endorsement) bool {
	pub, mldsaPub, ok := d.netKeysOf(en.SignerID)
	if !ok {
		return false
	}
	if en.Invite == nil {
		return verifyNetSig(pub, mldsaPub, entryMsg(e), en.Sig, en.SigMLDSA)
	}
	c := *en.Invite
	if !verifyNetSig(pub, mldsaPub, inviteMsg(en.SignerID, c), c.IssuerSig, c.IssuerSigMLDSA) {
		return false
	}
	if !verifyNetSig(c.Pub, c.MLDSAPub, entryMsg(e), en.Sig, en.SigMLDSA) {
		return false
	}
	return d.inviteUsable(c, e.DeviceID)
}

// inviteUsable reports whether the invitation c can still admit device
// id: id already used it, or fewer than c.Count devices did.
func (d DeviceSection) inviteUsable(c InviteCert, id []byte) bool {
	used := d.InviteUses[inviteKey(c)]
	for _, u := range used {
		if bytes.Equal(u, id) {
			return true
		}
	}
	return len(used) < c.Count
}

// inviteKey is the InviteUses key of invitation c: its public key in
// hex (JSON object keys must be valid UTF-8).
func inviteKey(c InviteCert) string {
	return hex.EncodeToString(c.Pub)
}

// recordInviteUse records that device id entered the network through
// the invitation of en, if any.
func (d *DeviceSection) recordInviteUse(en Endorsement, id []byte) {
	if en.Invite == nil {
		return
	}
	k := inviteKey(*en.Invite)
	for _, u := range d.InviteUses[k] {
		if bytes.Equal(u, id) {
			return
		}
	}
	if d.InviteUses == nil {
		d.InviteUses = map[string][][]byte{}
	}
	d.InviteUses[k] = append(d.InviteUses[k], append([]byte(nil), id...))
}

// hasEndorsement reports whether e already carries an endorsement by
// signerID of the same kind as en.
func hasEndorsement(e SiblingEntry, en Endorsement) bool {
	for _, x := range e.Endorsements {
		if bytes.Equal(x.SignerID, en.SignerID) && (x.Invite == nil) == (en.Invite == nil) {
			return true
		}
	}
	return false
}

// Kinds of NetProof.
const (
	NetActionRemoteNuke = "remote_nuke"
	NetActionDetach     = "detach"
)

// NetProof is a removal of TargetID from the sibling network, signed by
// EmitterID with its network key: a detach, or a remote_nuke command
// and its alert.
type NetProof struct {
	Kind      string    `json:"kind"`
	EmitterID []byte    `json:"emitter_id"`
	TargetID  []byte    `json:"target_id"`
	Ts        time.Time `json:"ts"`
	Sig       []byte    `json:"sig"`
	SigMLDSA  []byte    `json:"sig_mldsa"`
}

func netProofMsg(p NetProof) []byte {
	msg := []byte("neutrino-net-action-v1")
	for _, f := range [][]byte{[]byte(p.Kind), p.EmitterID, p.TargetID, []byte(p.Ts.UTC().Format(time.RFC3339Nano))} {
		msg = appendField(msg, f)
	}
	return msg
}

// signNetProof returns a NetProof of kind for targetID by emitterID,
// signed with s.
func signNetProof(s NetSigner, kind string, emitterID, targetID []byte) (NetProof, error) {
	p := NetProof{Kind: kind, EmitterID: append([]byte(nil), emitterID...), TargetID: append([]byte(nil), targetID...), Ts: time.Now().UTC()}
	var err error
	p.Sig, p.SigMLDSA, err = s.Sign(netProofMsg(p))
	return p, err
}

// validProof reports whether p is signed by the network key of its
// emitter, as known on this device.
func (d DeviceSection) validProof(p NetProof) bool {
	pub, mldsaPub, ok := d.netKeysOf(p.EmitterID)
	return ok && verifyNetSig(pub, mldsaPub, netProofMsg(p), p.Sig, p.SigMLDSA)
}
