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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// ErrNetPassword is returned when a device network password does not
// open this device's network key.
var ErrNetPassword = errors.New("device network password rejected")

// netKeyPlainLen is the plaintext length of a sealed network key: the
// seed of a keymodel.HybridSigner.
const netKeyPlainLen = 64

// sealNetKey generates a network key and seals it under
// Argon2id(password): fills d's NetKey* fields and its public half.
func (d *DeviceSection) sealNetKey(password string) error {
	if password == "" {
		return errors.New(i18n.T("keystore.err_net_password_empty"))
	}
	k, err := keymodel.GenerateHybridSigner()
	if err != nil {
		return errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	if err := d.wrapNetKey(password, k.Seed()); err != nil {
		return err
	}
	d.NetKey = k.Public()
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
func (d DeviceSection) netSigner(password string) (*keymodel.HybridSigner, error) {
	plain, err := d.netKeyPlain(password)
	if err != nil {
		return nil, err
	}
	return keymodel.HybridSignerFromSeed(plain)
}

// CheckNetPassword reports whether password opens this device's network
// key. An error for a duress session.
func (u *UnlockedSlot) CheckNetPassword(password string) error {
	d, ok := u.Devices()
	if !ok {
		return errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	_, err := d.netSigner(password)
	return err
}

// ChangeNetPassword seals this device's network key again under
// newPassword, after opening it with oldPassword. The key itself, and so
// its public half in the sibling entries, never changes. newPassword
// must differ from the session's file and identity passwords.
func (u *UnlockedSlot) ChangeNetPassword(path, oldPassword, newPassword string) error {
	if newPassword == "" {
		return errors.New(i18n.T("keystore.err_net_password_empty"))
	}
	if u.MatchesSessionPassword(newPassword) {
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

// Invite is an invitation as carried in a backup: the certificate its
// issuer signed and the seed of the key that endorses, for the issuer,
// the devices born from that backup, sealed under Argon2id of the
// issuer's network password, so the 24 words and the backup alone never
// bring a device into the sibling network.
type Invite struct {
	IssuerID    []byte              `json:"issuer_id"`
	IssuerLabel string              `json:"issuer_label,omitempty"`
	Cert        keymodel.InviteCert `json:"cert"`
	KeySalt     []byte              `json:"key_salt"`
	KeyNonce    []byte              `json:"key_nonce"`
	KeySealed   []byte              `json:"key_sealed"`

	// key is the seed opened with the issuer's network password
	// (OpenKey). Not serialized.
	key []byte
}

// OpenKey opens the invitation's key with the issuer's network
// password; ErrNetPassword if password does not open it.
func (iv *Invite) OpenKey(password string) error {
	plain, err := aesgcmDecrypt(deriveKey([]byte(password), iv.KeySalt), iv.KeyNonce, iv.KeySealed)
	if err != nil || len(plain) != netKeyPlainLen {
		return ErrNetPassword
	}
	iv.key = plain
	return nil
}

func appendField(msg, f []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(f)))
	return append(append(msg, n[:]...), f...)
}

// memberCert is the network certificate of entry e.
func memberCert(e SiblingEntry) keymodel.MemberCert {
	return keymodel.MemberCert{Member: e.Device, NetKey: e.NetKey, Issued: e.Issued, Endorsements: e.Endorsements}
}

// ownMemberCert is this device's own network certificate.
func (d DeviceSection) ownMemberCert() keymodel.MemberCert {
	dev, _ := d.DevicePub()
	return keymodel.MemberCert{Member: dev, NetKey: d.NetKey, Issued: d.NetIssued, Endorsements: d.OwnEndorsements}
}

// NewInvite creates an invitation, signed by this device's network key
// opened with password, to carry in a backup, its key sealed under the
// same password. Any number of devices can be born from the backup: each
// enters to confirm until enough members confirm it.
func (u *UnlockedSlot) NewInvite(password string) (Invite, error) {
	d, ok := u.Devices()
	if !ok {
		return Invite{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	signer, err := d.netSigner(password)
	if err != nil {
		return Invite{}, err
	}
	cert, key, err := keymodel.NewInvite(d.MemberID(), signer)
	if err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_slot_random", err))
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return Invite{}, errors.New(i18n.T("keystore.err_nonce", err))
	}
	sealed, err := aesgcmEncrypt(deriveKey([]byte(password), salt), nonce, key.Seed())
	if err != nil {
		return Invite{}, err
	}
	return Invite{IssuerID: append([]byte(nil), d.DeviceID...), IssuerLabel: u.Identity.DeviceLabel, Cert: cert, KeySalt: salt, KeyNonce: nonce, KeySealed: sealed}, nil
}

// network builds the sibling network as this device holds it
// (keymodel.BuildNetwork): this device, its siblings and the detached
// devices, which still count for the threshold, with the founder first
// in NetOrder; the states do not depend on the order.
func (d DeviceSection) network(now time.Time) *keymodel.Graph {
	byID := map[string]keymodel.NetMember{string(d.DeviceID): {Cert: d.ownMemberCert()}}
	for _, s := range d.Siblings {
		byID[string(s.DeviceID)] = keymodel.NetMember{Cert: memberCert(s)}
	}
	for _, x := range d.Detached {
		if x.Entry != nil {
			m := keymodel.NetMember{Cert: memberCert(*x.Entry), Gone: true}
			// A member removed as seized from a time: its confirmations
			// count only for the members the order lists.
			if x.Proof != nil && x.Proof.Kind == NetActionRemoteNuke && !x.Proof.Since.IsZero() {
				m.Legit = []keymodel.KeyID{}
				for _, id := range x.Proof.Legit {
					if k, ok := d.anyMemberKeyID(id); ok {
						m.Legit = append(m.Legit, k)
					}
				}
			}
			byID[string(x.DeviceID)] = m
		}
	}
	var members []keymodel.NetMember
	seen := map[string]bool{}
	add := func(id []byte) {
		if m, ok := byID[string(id)]; ok && !seen[string(id)] {
			seen[string(id)] = true
			members = append(members, m)
		}
	}
	for _, id := range d.NetOrder {
		add(id)
	}
	add(d.DeviceID)
	for _, s := range d.Siblings {
		add(s.DeviceID)
	}
	var founder keymodel.KeyID
	if len(members) > 0 {
		founder = members[0].Cert.Member.ID()
	}
	return keymodel.BuildNetwork(founder, members, now.UTC().Unix())
}

// memberKeyID returns the network ID of device id: this device's or a
// sibling's.
func (d DeviceSection) memberKeyID(id []byte) (keymodel.KeyID, bool) {
	if bytes.Equal(id, d.DeviceID) {
		return d.MemberID(), true
	}
	if i, ok := d.siblingIndex(id); ok {
		return d.Siblings[i].Device.ID(), true
	}
	return keymodel.KeyID{}, false
}

// anyMemberKeyID returns the network ID of device id: this device, a
// sibling or a device that left.
func (d DeviceSection) anyMemberKeyID(id []byte) (keymodel.KeyID, bool) {
	if k, ok := d.memberKeyID(id); ok {
		return k, true
	}
	for _, x := range d.Detached {
		if bytes.Equal(x.DeviceID, id) && x.Entry != nil {
			return x.Entry.Device.ID(), true
		}
	}
	return keymodel.KeyID{}, false
}

// legitBefore lists the members this device saw enter at or before
// since, on its own clock (Admitted), itself and the devices that left
// included, target excluded.
func (d DeviceSection) legitBefore(target []byte, since time.Time) [][]byte {
	out := [][]byte{append([]byte(nil), d.DeviceID...)}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, target) || s.Admitted.After(since) {
			continue
		}
		out = append(out, append([]byte(nil), s.DeviceID...))
	}
	for _, x := range d.Detached {
		if !bytes.Equal(x.DeviceID, target) {
			out = append(out, append([]byte(nil), x.DeviceID...))
		}
	}
	return out
}

// NetSeizedAfter returns the names of the siblings target confirmed in
// the network that this device saw enter after since: with target
// removed as seized from since, they have to be confirmed again.
func (u *UnlockedSlot) NetSeizedAfter(target []byte, since time.Time) []string {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	tk, ok := d.memberKeyID(target)
	if !ok {
		return nil
	}
	var out []string
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, target) || !s.Admitted.After(since) {
			continue
		}
		for _, e := range s.Endorsements {
			if e.Signer == tk {
				out = append(out, s.Label)
				break
			}
		}
	}
	return out
}

// memberState returns the network state of device id on this device.
func (d DeviceSection) memberState(g *keymodel.Graph, id []byte, now time.Time) (keymodel.State, bool) {
	k, ok := d.memberKeyID(id)
	if !ok {
		return 0, false
	}
	return g.State(k, now.UTC().Unix())
}

// activeNetKey returns the network key of device id while it is an
// active member of the network: a member to confirm, or one that left,
// signs nothing that counts.
func (d DeviceSection) activeNetKey(g *keymodel.Graph, id []byte, now time.Time) (keymodel.HybridPub, bool) {
	k, ok := d.memberKeyID(id)
	if !ok || !g.Active(k, now.UTC().Unix()) {
		return keymodel.HybridPub{}, false
	}
	return g.NetKeyOf(k)
}

// SiblingState is the network state of a sibling as this device holds
// it.
type SiblingState int

// Network states of a sibling. SiblingNone, the zero value, is the state
// of a device that is not a sibling: a lookup in SiblingStates of a device
// it does not list.
const (
	SiblingNone SiblingState = iota
	SiblingValid
	SiblingToConfirm
	SiblingOther
)

// SiblingStates returns the network state of every sibling, by
// DeviceID.
func (u *UnlockedSlot) SiblingStates() map[string]SiblingState {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	now := time.Now()
	g := d.network(now)
	out := map[string]SiblingState{}
	for _, s := range d.Siblings {
		st, _ := g.State(s.Device.ID(), now.UTC().Unix())
		switch st {
		case keymodel.Valid, keymodel.Contested:
			out[string(s.DeviceID)] = SiblingValid
		case keymodel.ToConfirm:
			out[string(s.DeviceID)] = SiblingToConfirm
		default:
			out[string(s.DeviceID)] = SiblingOther
		}
	}
	return out
}

// Kinds of NetProof.
const (
	NetActionRemoteNuke = "remote_nuke"
	NetActionDetach     = "detach"
	// NetActionLeave is a device leaving the network on its own,
	// signed by its own network key alone (LeaveNetwork).
	NetActionLeave = "leave"
)

// NetProof is a removal of TargetID from the sibling network asked by
// EmitterID, signed with its network key: a detach, or a remote_nuke
// command and its alert. Cosigns are the network-key signatures of the
// other members that confirmed it, over the same message; the order
// holds once its signers reach the network threshold (proofComplete).
type NetProof struct {
	Kind      string    `json:"kind"`
	EmitterID []byte    `json:"emitter_id"`
	TargetID  []byte    `json:"target_id"`
	Ts        time.Time `json:"ts"`
	// Since, for a remote nuke, is the time from which the issuer
	// declared the target no longer in its possession: whoever confirms
	// the order asks the target's removal with it.
	Since time.Time `json:"since,omitempty"`
	// Legit lists, with Since, the members (DeviceIDs) the issuer saw
	// enter before that time, on its own clock: once the target leaves,
	// its confirmations of any other member stop counting.
	Legit   [][]byte           `json:"legit,omitempty"`
	Sig     keymodel.HybridSig `json:"sig"`
	Cosigns []NetCosign        `json:"cosigns,omitempty"`
}

// NetCosign is a member's confirmation of a NetProof.
type NetCosign struct {
	EmitterID []byte             `json:"emitter_id"`
	Sig       keymodel.HybridSig `json:"sig"`
}

func netProofMsg(p NetProof) []byte {
	msg := []byte("neutrino-net-action-v3")
	since := ""
	if !p.Since.IsZero() {
		since = p.Since.UTC().Format(time.RFC3339Nano)
	}
	for _, f := range [][]byte{[]byte(p.Kind), p.EmitterID, p.TargetID, []byte(p.Ts.UTC().Format(time.RFC3339Nano)), []byte(since)} {
		msg = appendField(msg, f)
	}
	for _, id := range p.Legit {
		msg = appendField(msg, id)
	}
	return msg
}

// signNetProof returns a NetProof of kind for targetID by emitterID,
// signed with s.
func signNetProof(s *keymodel.HybridSigner, kind string, emitterID, targetID []byte, since time.Time, legit [][]byte) NetProof {
	p := NetProof{Kind: kind, EmitterID: append([]byte(nil), emitterID...), TargetID: append([]byte(nil), targetID...), Ts: time.Now().UTC()}
	if !since.IsZero() {
		p.Since = since.UTC()
		p.Legit = legit
	}
	p.Sig = s.Sign(netProofMsg(p))
	return p
}

// validProof reports whether p is signed by the network key of its
// emitter, an active member of the network as held on this device.
func (d DeviceSection) validProof(p NetProof) bool {
	pub, ok := d.activeNetKey(d.network(time.Now()), p.EmitterID, time.Now())
	return ok && pub.Verify(netProofMsg(p), p.Sig)
}
