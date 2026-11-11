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
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"neutrino/internal/i18n"
)

// devicesSectionInitialSize is the plaintext size of a new devices
// section: a 4-byte big-endian length prefix, the payload, then random
// padding up to this size. The size doubles whenever the payload no
// longer fits and never shrinks, so the ciphertext length reveals only
// the largest content the section ever held, rounded up to a power of
// two.
const devicesSectionInitialSize = 16 * 1024

// DeviceSection is the content of the file's devices section, outside
// every slot and independent of the identities. Its key K_devices is
// sealed only in the real identities' slots (Keystore.DevicesAccess),
// never in duress's: whoever opens duress never sees it.
type DeviceSection struct {
	// DeviceID identifies this file among its sibling devices, created
	// once when the file is created and shared by every real identity
	// in it.
	DeviceID []byte `json:"device_id"`
	// DeviceLabel is the name the user chose for this device. Duress
	// keeps its own copy in its slot (Keystore.DeviceLabel), updated by
	// SaveDeviceLabel.
	DeviceLabel string `json:"device_label,omitempty"`
	// DeviceKey, DeviceMLKEMKey, DeviceMLDSAKey are the file-level
	// device keys: Ed25519 private key (64 bytes), ML-KEM-768
	// decapsulation key seed (64 bytes), ML-DSA-65 seed (32 bytes).
	// Distinct from the per-identity Keystore.DevicePriv.
	DeviceKey      []byte `json:"device_key"`
	DeviceMLKEMKey []byte `json:"device_mlkem_key"`
	DeviceMLDSAKey []byte `json:"device_mldsa_key"`
	// Siblings lists the other devices of the sibling network, never
	// this one.
	Siblings []SiblingEntry `json:"siblings,omitempty"`
	// BlobCounter is the counter of the last blob this device emitted.
	BlobCounter uint64 `json:"blob_counter,omitempty"`
	// LastBlob holds, per emitter (hex DeviceID), the counter up to which
	// every blob was received; SeenAbove the counters received beyond it.
	// A received counter not among Blobs is a blob already dropped.
	LastBlob  map[string]uint64   `json:"last_blob,omitempty"`
	SeenAbove map[string][]uint64 `json:"seen_above,omitempty"`
	// Blobs are the identity updates, real or empty, this device holds
	// until each is relayed and tried by every real identity, or
	// expires.
	Blobs []StoredBlob `json:"blobs,omitempty"`
	// UpdateSize is the content length of the last real update this
	// device emitted, the length of its empty ones.
	UpdateSize int `json:"update_size,omitempty"`
	// NextEmpty is when this device sends its next empty update.
	NextEmpty time.Time `json:"next_empty,omitempty"`
	// Alerts are the open alerts; ClosedAlerts the closed ones whose
	// states this device still has to deliver.
	Alerts       []Alert `json:"alerts,omitempty"`
	ClosedAlerts []Alert `json:"closed_alerts,omitempty"`
	// Detached are the devices removed from the network (detach, or the
	// target of a closed alert), never added back to Siblings: an alert
	// or state for one of them is ignored.
	Detached []DetachedEntry `json:"detached,omitempty"`
	// Introduce are the DeviceIDs of the siblings this device still has
	// to introduce itself to (the device whose backup it was restored
	// from), until a device-channel handshake with each succeeds.
	Introduce [][]byte `json:"introduce,omitempty"`
	// PendingNukes are the signed remote_nuke commands this device
	// delivers to their targets, its own or learned from an alert, kept
	// until each target acknowledges or leaves the network.
	PendingNukes []NetProof `json:"pending_nukes,omitempty"`
	// NetKeySalt, NetKeyNonce, NetKeySealed hold this device's network
	// key (Ed25519 private key, then ML-DSA-65 seed) sealed under
	// Argon2id(device network password); NetPub and NetMLDSAPub are its
	// public halves, carried in this device's sibling entry.
	NetKeySalt   []byte `json:"net_key_salt,omitempty"`
	NetKeyNonce  []byte `json:"net_key_nonce,omitempty"`
	NetKeySealed []byte `json:"net_key_sealed,omitempty"`
	NetPub       []byte `json:"net_pub,omitempty"`
	NetMLDSAPub  []byte `json:"net_mldsa_pub,omitempty"`
	// OwnEndorsements are the endorsements of this device's own entry
	// it carries itself: the invitation of the backup it was born from.
	OwnEndorsements []Endorsement `json:"own_endorsements,omitempty"`
	// InviteUses lists, per invitation (its public key), the devices
	// that entered the network through it.
	InviteUses map[string][][]byte `json:"invite_uses,omitempty"`
	// EntryOutbox lists the device data this device still has to deliver,
	// each to one sibling, until that sibling acknowledges it.
	EntryOutbox []EntryDelivery `json:"entry_outbox,omitempty"`
	// PendingEntries are received device data endorsed only by devices
	// not known yet, retried at every merge until the chain resolves.
	PendingEntries []SiblingEntry `json:"pending_entries,omitempty"`
	// Outbox lists the exit proofs, alerts and states this device still
	// has to deliver, each to one sibling, until that sibling
	// acknowledges it.
	Outbox []Delivery `json:"outbox,omitempty"`
	// PendingExits are received exit proofs signed by devices not known
	// yet, retried until the signer is known.
	PendingExits []NetProof `json:"pending_exits,omitempty"`
	// SlotPool is the growth pool (growth_pool.go) over the file's slot
	// indices still unassigned noise, shared by every real identity.
	// Duress, which cannot read this section, keeps an unrelated
	// decoy pool in its own slot (Keystore.SlotPendingNoise).
	SlotPool growthPool `json:"slot_pool"`
}

// EntryDelivery is one pending delivery: the data of device About to
// sibling To.
type EntryDelivery struct {
	To    []byte `json:"to"`
	About []byte `json:"about"`
}

// maxPendingEntries bounds PendingEntries; the oldest is dropped first.
const maxPendingEntries = 64

// SiblingEntry describes one device of the sibling network. Network
// addresses are derived from the public keys with the network in use
// (Tor or I2P), so an entry never depends on the network it was
// learned on.
type SiblingEntry struct {
	DeviceID []byte `json:"device_id"`
	Label    string `json:"label,omitempty"`
	// DevicePub, DeviceMLKEMPub, DeviceMLDSAPub are the public halves
	// of the sibling's file-level device keys; DevicePub also gives the
	// address of its device hidden service.
	DevicePub      []byte `json:"device_pub"`
	DeviceMLKEMPub []byte `json:"device_mlkem_pub"`
	DeviceMLDSAPub []byte `json:"device_mldsa_pub"`
	// DuressPub is the network public key of the sibling's duress
	// identity, which gives the address of its hidden service.
	DuressPub []byte `json:"duress_pub"`
	// LastSeen is the sibling's latest sign of life, generated by the
	// sibling itself and signed with its device key (LastSeenSig, see
	// heartbeatMsg), so an intermediate device can relay it but never
	// forge or refresh it.
	LastSeen    time.Time `json:"last_seen,omitempty"`
	LastSeenSig []byte    `json:"last_seen_sig,omitempty"`
	// NetPub and NetMLDSAPub are the public halves of the sibling's
	// network key, which signs its detach, remote_nuke and alert, and
	// the entries it admits.
	NetPub      []byte `json:"net_pub,omitempty"`
	NetMLDSAPub []byte `json:"net_mldsa_pub,omitempty"`
	// Endorsements admit the entry into the network: one of them must
	// be valid on the receiving device (validEndorsement).
	Endorsements []Endorsement `json:"endorsements,omitempty"`
	// Admitted is when this device took the entry, on its own clock:
	// the start of the silence of a sibling never heard from. Never
	// sent.
	Admitted time.Time `json:"admitted,omitempty"`
}

// newDeviceSection returns the devices section of a new file, with
// deviceID and label and freshly generated device keys.
func newDeviceSection(deviceID []byte, label string) (DeviceSection, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return DeviceSection{}, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	mlkemDK, err := mlkem.GenerateKey768()
	if err != nil {
		return DeviceSection{}, errors.New(i18n.T("keystore.err_gen_mlkem_key", err))
	}
	mldsaSeed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(mldsaSeed); err != nil {
		return DeviceSection{}, errors.New(i18n.T("keystore.err_gen_mldsa_key", err))
	}
	return DeviceSection{
		DeviceID:       append([]byte(nil), deviceID...),
		DeviceLabel:    label,
		DeviceKey:      []byte(priv),
		DeviceMLKEMKey: mlkemDK.Bytes(),
		DeviceMLDSAKey: mldsaSeed,
	}, nil
}

// DevicePrivKey returns the Ed25519 private key of the file-level
// device key, nil if absent.
func (d DeviceSection) DevicePrivKey() ed25519.PrivateKey {
	if len(d.DeviceKey) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(d.DeviceKey)
}

// DevicePubKey returns the Ed25519 public key of the file-level device
// key.
func (d DeviceSection) DevicePubKey() ed25519.PublicKey {
	if len(d.DeviceKey) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(d.DeviceKey).Public().(ed25519.PublicKey)
}

// sealDevicesSection encrypts d under key, padded to the smallest power
// of two times devicesSectionInitialSize that holds it and is not
// smaller than prevSize (the current plaintext size, 0 for a new
// section).
func sealDevicesSection(key []byte, d DeviceSection, prevSize int) (settingsSection, int, error) {
	payload, err := json.Marshal(d)
	if err != nil {
		return settingsSection{}, 0, errors.New(i18n.T("keystore.err_marshal", err))
	}
	size := devicesSectionInitialSize
	for size < prevSize {
		size *= 2
	}
	for len(payload) > size-4 {
		size *= 2
	}
	plain := make([]byte, size)
	binary.BigEndian.PutUint32(plain[:4], uint32(len(payload)))
	copy(plain[4:], payload)
	if _, err := rand.Read(plain[4+len(payload):]); err != nil {
		return settingsSection{}, 0, errors.New(i18n.T("keystore.err_slot_random", err))
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return settingsSection{}, 0, errors.New(i18n.T("keystore.err_nonce", err))
	}
	ct, err := aesgcmEncrypt(key, nonce, plain)
	if err != nil {
		return settingsSection{}, 0, err
	}
	return settingsSection{Nonce: nonce, Content: ct}, size, nil
}

// openDevicesSection decrypts s under key and returns its content and
// plaintext size.
func openDevicesSection(key []byte, s settingsSection) (DeviceSection, int, error) {
	if len(s.Nonce) != nonceLen {
		return DeviceSection{}, 0, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	plain, err := aesgcmDecrypt(key, s.Nonce, s.Content)
	if err != nil || len(plain) < 4 {
		return DeviceSection{}, 0, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	n := binary.BigEndian.Uint32(plain[:4])
	if int(n) > len(plain)-4 {
		return DeviceSection{}, 0, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	var d DeviceSection
	if err := json.Unmarshal(plain[4:4+n], &d); err != nil {
		return DeviceSection{}, 0, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return d, len(plain), nil
}

// applyDeviceSection copies the file-level fields of d onto ks, which
// holds them only in memory (see realSlotPlain).
func applyDeviceSection(ks *Keystore, d DeviceSection) {
	ks.DeviceID = append([]byte(nil), d.DeviceID...)
	ks.DeviceLabel = d.DeviceLabel
}

// realSlotPlain serializes a real identity's slot content without the
// file-level fields kept in the devices section (DeviceID,
// DeviceLabel), so they exist in one place only. Duress, which cannot
// read the devices section, keeps its own copy and is serialized as
// is.
func realSlotPlain(ks *Keystore) ([]byte, error) {
	cp := *ks
	cp.DeviceID = nil
	cp.DeviceLabel = ""
	plain, err := json.Marshal(&cp)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_marshal", err))
	}
	return plain, nil
}

// Devices returns a copy of the devices section of the session's file.
// ok is false for a duress session, which has no access to it.
func (u *UnlockedSlot) Devices() (DeviceSection, bool) {
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.DevicesKey == nil {
		return DeviceSection{}, false
	}
	d, _, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return DeviceSection{}, false
	}
	return d, true
}

// SaveDeviceLabel renames this device and writes the file. From a real
// identity it updates the devices section and duress's own copy
// (reached through DuressAccess); from duress it updates only duress's
// slot.
func (u *UnlockedSlot) SaveDeviceLabel(path, label string) error {
	if u.DevicesKey == nil {
		u.Identity.SetDeviceLabel(label)
		return u.SaveSlot(path)
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return errSlotObliterated
	}
	d, size, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return err
	}
	d.DeviceLabel = label
	d.queueEntry(d.DeviceID)
	sec, _, err := sealDevicesSection(u.DevicesKey, d, size)
	if err != nil {
		return err
	}
	duressIdx, duressKi, duress, err := u.openDuressContentLocked()
	if err != nil {
		return err
	}
	duress.DeviceLabel = label
	duressPlain, err := json.Marshal(duress)
	if err != nil {
		return errors.New(i18n.T("keystore.err_marshal", err))
	}
	if err := sealSlotContent(&u.Container.Slots[duressIdx], duressKi, duressPlain); err != nil {
		return err
	}
	u.Container.Devices = sec
	u.Identity.mu.Lock()
	u.Identity.DeviceLabel = label
	u.Identity.mu.Unlock()
	return WriteSlotContainer(path, u.Container)
}

// randomDevicesAccessField returns random bytes shaped like a real
// DevicesAccess, for duress and noise slots.
func randomDevicesAccessField() (SettingsAccessField, error) {
	return randomSettingsAccessField()
}

// ownSiblingEntry describes this device as a SiblingEntry, from d and
// the public key of this file's duress identity.
func ownSiblingEntry(d DeviceSection, duressPub []byte, now time.Time) (SiblingEntry, error) {
	if len(d.DeviceKey) != ed25519.PrivateKeySize {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	dk, err := mlkem.NewDecapsulationKey768(d.DeviceMLKEMKey)
	if err != nil {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	if len(d.DeviceMLDSAKey) != mldsa65.SeedSize {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], d.DeviceMLDSAKey)
	mldsaPub, _ := mldsa65.NewKeyFromSeed(&seed)
	mldsaPubBytes, err := mldsaPub.MarshalBinary()
	if err != nil {
		return SiblingEntry{}, errors.New(i18n.T("keystore.err_marshal", err))
	}
	now = now.UTC()
	return SiblingEntry{
		DeviceID:       append([]byte(nil), d.DeviceID...),
		Label:          d.DeviceLabel,
		DevicePub:      []byte(d.DevicePubKey()),
		DeviceMLKEMPub: dk.EncapsulationKey().Bytes(),
		DeviceMLDSAPub: mldsaPubBytes,
		DuressPub:      append([]byte(nil), duressPub...),
		LastSeen:       now,
		LastSeenSig:    ed25519.Sign(d.DevicePrivKey(), heartbeatMsg(d.DeviceID, now)),
		NetPub:         append([]byte(nil), d.NetPub...),
		NetMLDSAPub:    append([]byte(nil), d.NetMLDSAPub...),
		Endorsements:   append([]Endorsement(nil), d.OwnEndorsements...),
	}, nil
}

// heartbeatMsg is the message signed for a sign of life: label,
// DeviceID length and bytes, then the timestamp in RFC 3339 with
// nanoseconds.
func heartbeatMsg(deviceID []byte, ts time.Time) []byte {
	msg := []byte("neutrino-heartbeat-v1")
	msg = append(msg, byte(len(deviceID)))
	msg = append(msg, deviceID...)
	return append(msg, ts.UTC().Format(time.RFC3339Nano)...)
}

// validHeartbeat reports whether e.LastSeenSig signs e.LastSeen for
// e.DeviceID under devicePub.
func validHeartbeat(e SiblingEntry, devicePub []byte) bool {
	if len(devicePub) != ed25519.PublicKeySize || e.LastSeen.IsZero() {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(devicePub), heartbeatMsg(e.DeviceID, e.LastSeen), e.LastSeenSig)
}

// Heartbeat is a sign of life: the sender's DeviceID and a timestamp
// signed with its device key, nothing else.
type Heartbeat struct {
	DeviceID []byte    `json:"device_id"`
	Ts       time.Time `json:"ts"`
	Sig      []byte    `json:"sig"`
}

// Heartbeat returns this device's sign of life, signed now. ok is false
// for a duress session.
func (u *UnlockedSlot) Heartbeat() (Heartbeat, bool, error) {
	if u.DevicesKey == nil {
		return Heartbeat{}, false, nil
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	d, _, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return Heartbeat{}, false, err
	}
	if len(d.DeviceKey) != ed25519.PrivateKeySize {
		return Heartbeat{}, false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	now := time.Now().UTC()
	return Heartbeat{
		DeviceID: append([]byte(nil), d.DeviceID...),
		Ts:       now,
		Sig:      ed25519.Sign(d.DevicePrivKey(), heartbeatMsg(d.DeviceID, now)),
	}, true, nil
}

// ReceiveHeartbeat records hb as the latest sign of life of the sibling
// it names, if that sibling is known, the signature verifies under its
// device key and hb is newer than the one held. Reports whether it was
// recorded; the file is written only then. A no-op for a duress session.
func (u *UnlockedSlot) ReceiveHeartbeat(path string, hb Heartbeat) (bool, error) {
	if u.DevicesKey == nil {
		return false, nil
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return false, errSlotObliterated
	}
	d, size, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return false, err
	}
	i, ok := d.siblingIndex(hb.DeviceID)
	if !ok {
		return false, nil
	}
	cur := &d.Siblings[i]
	in := SiblingEntry{DeviceID: hb.DeviceID, LastSeen: hb.Ts, LastSeenSig: hb.Sig}
	if !hb.Ts.After(cur.LastSeen) || !validHeartbeat(in, cur.DevicePub) {
		return false, nil
	}
	cur.LastSeen, cur.LastSeenSig = hb.Ts.UTC(), append([]byte(nil), hb.Sig...)
	sec, _, err := sealDevicesSection(u.DevicesKey, d, size)
	if err != nil {
		return false, err
	}
	u.Container.Devices = sec
	return true, WriteSlotContainer(path, u.Container)
}

// SiblingSyncEntries returns this device's own entry followed by every
// known sibling, the list sent to another device of the sibling
// network. ok is false for a duress session.
func (u *UnlockedSlot) SiblingSyncEntries() ([]SiblingEntry, bool, error) {
	if u.DevicesKey == nil {
		return nil, false, nil
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	d, _, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return nil, false, err
	}
	_, _, duress, err := u.openDuressContentLocked()
	if err != nil {
		return nil, false, err
	}
	own, err := ownSiblingEntry(d, duress.NetworkIdentityPrivKey().Public().(ed25519.PublicKey), time.Now().UTC())
	if err != nil {
		return nil, false, err
	}
	return append([]SiblingEntry{own}, d.Siblings...), true, nil
}

// SiblingJoin reports a device that entered the sibling list: its name
// and the name of the device that presented it (the signer of the
// endorsement that admitted it).
type SiblingJoin struct {
	Label     string
	Presenter string
}

// mergeSiblingEntries adds or updates every entry of incoming, and of
// PendingEntries, in d.Siblings, matched by DeviceID, skipping this
// device itself and any detached device. A new entry is taken only with
// an endorsement valid on this device (validEndorsement), from a device
// already known or an invitation one of them issued, unless trusted;
// one endorsed only by devices not known yet waits in PendingEntries
// and is retried once another entry is taken. A known entry keeps its
// keys and takes the endorsements valid here that it lacks, and its
// label only from sender, the device the entry describes. Every new or
// changed entry is queued for delivery to every sibling, and a new
// sibling gets the data of every device this one knows.
func (d *DeviceSection) mergeSiblingEntries(incoming []SiblingEntry, trusted bool, sender []byte) (joins []SiblingJoin, changed bool) {
	pending := append(append([]SiblingEntry(nil), incoming...), d.PendingEntries...)
	d.PendingEntries = nil
	for {
		var later []SiblingEntry
		progress := false
		for _, in := range pending {
			if len(in.DeviceID) == 0 || bytes.Equal(in.DeviceID, d.DeviceID) || d.isDetached(in.DeviceID) {
				continue
			}
			if i, ok := d.siblingIndex(in.DeviceID); ok {
				if d.updateSibling(i, in, bytes.Equal(sender, in.DeviceID)) {
					d.queueEntry(in.DeviceID)
					changed = true
				}
				continue
			}
			valid := d.validEndorsements(in)
			if !trusted && len(valid) == 0 {
				later = append(later, in)
				continue
			}
			in.Endorsements = valid
			for _, en := range valid {
				d.recordInviteUse(en, in.DeviceID)
			}
			if !validHeartbeat(in, in.DevicePub) {
				in.LastSeen, in.LastSeenSig = time.Time{}, nil
			}
			in.Admitted = time.Now().UTC()
			d.Siblings = append(d.Siblings, in)
			if !trusted {
				joins = append(joins, SiblingJoin{Label: in.Label, Presenter: d.presenterOf(in)})
				d.queueEntry(in.DeviceID)
				d.queueAllTo(in.DeviceID)
				d.queueNetStateTo(in.DeviceID)
			}
			changed, progress = true, true
		}
		if !progress || len(later) == 0 {
			d.keepPending(later)
			return joins, changed
		}
		pending = later
	}
}

// keepPending stores entries in PendingEntries, one per DeviceID, the
// most recent kept, at most maxPendingEntries.
func (d *DeviceSection) keepPending(entries []SiblingEntry) {
	for _, e := range entries {
		out := d.PendingEntries[:0]
		for _, p := range d.PendingEntries {
			if !bytes.Equal(p.DeviceID, e.DeviceID) {
				out = append(out, p)
			}
		}
		d.PendingEntries = append(out, e)
	}
	if n := len(d.PendingEntries); n > maxPendingEntries {
		d.PendingEntries = append([]SiblingEntry(nil), d.PendingEntries[n-maxPendingEntries:]...)
	}
}

// presenterOf returns the name of the device whose endorsement admitted
// e: the signer of its first endorsement (the invitation's issuer for
// an endorsement by invitation).
func (d DeviceSection) presenterOf(e SiblingEntry) string {
	if len(e.Endorsements) == 0 {
		return ""
	}
	id := e.Endorsements[0].SignerID
	if bytes.Equal(id, d.DeviceID) {
		return d.DeviceLabel
	}
	if i, ok := d.siblingIndex(id); ok && d.Siblings[i].Label != "" {
		return d.Siblings[i].Label
	}
	return hex.EncodeToString(id)
}

// queueDelivery queues the data of device about for sibling to, once.
func (d *DeviceSection) queueDelivery(to, about []byte) {
	if bytes.Equal(to, about) {
		return
	}
	for _, x := range d.EntryOutbox {
		if bytes.Equal(x.To, to) && bytes.Equal(x.About, about) {
			return
		}
	}
	d.EntryOutbox = append(d.EntryOutbox, EntryDelivery{To: append([]byte(nil), to...), About: append([]byte(nil), about...)})
}

// queueEntry queues the data of device about for every sibling.
func (d *DeviceSection) queueEntry(about []byte) {
	for _, s := range d.Siblings {
		d.queueDelivery(s.DeviceID, about)
	}
}

// queueAllTo queues for sibling to the data of this device and of every
// other sibling.
func (d *DeviceSection) queueAllTo(to []byte) {
	d.queueDelivery(to, d.DeviceID)
	for _, s := range d.Siblings {
		d.queueDelivery(to, s.DeviceID)
	}
}

// dropDeliveries removes every delivery to or about id.
func (d *DeviceSection) dropDeliveries(id []byte) {
	out := d.EntryOutbox[:0]
	for _, x := range d.EntryOutbox {
		if !bytes.Equal(x.To, id) && !bytes.Equal(x.About, id) {
			out = append(out, x)
		}
	}
	d.EntryOutbox = out
	pend := d.PendingEntries[:0]
	for _, p := range d.PendingEntries {
		if !bytes.Equal(p.DeviceID, id) {
			pend = append(pend, p)
		}
	}
	d.PendingEntries = pend
}

// siblingIndex returns the index of sibling id in d.Siblings.
func (d DeviceSection) siblingIndex(id []byte) (int, bool) {
	for i, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return i, true
		}
	}
	return 0, false
}

// updateSibling applies in to the known sibling at index i: the newer
// sign of life, the label if fromSelf (in comes from the device it
// describes), and the endorsements valid here that the entry does not
// carry yet. Its keys never change. Reports whether the data sent to
// other devices changed (label or endorsements).
func (d *DeviceSection) updateSibling(i int, in SiblingEntry, fromSelf bool) bool {
	cur := &d.Siblings[i]
	changed := false
	if in.LastSeen.After(cur.LastSeen) && validHeartbeat(in, cur.DevicePub) {
		cur.LastSeen, cur.LastSeenSig = in.LastSeen, in.LastSeenSig
	}
	if fromSelf && in.Label != cur.Label {
		cur.Label = in.Label
		changed = true
	}
	for _, en := range in.Endorsements {
		if hasEndorsement(*cur, en) || !d.validEndorsement(*cur, en) {
			continue
		}
		cur.Endorsements = append(cur.Endorsements, en)
		d.recordInviteUse(en, cur.DeviceID)
		changed = true
	}
	return changed
}

// validEndorsements returns the endorsements of in valid on this device.
func (d DeviceSection) validEndorsements(in SiblingEntry) []Endorsement {
	var out []Endorsement
	for _, en := range in.Endorsements {
		if d.validEndorsement(in, en) {
			out = append(out, en)
		}
	}
	return out
}

// MergeSiblings merges incoming, relayed device data, into the file's
// devices section (mergeSiblingEntries, no label from relayed data) and
// writes the file if anything changed. Returns the devices that entered
// the sibling list. A no-op for a duress session.
func (u *UnlockedSlot) MergeSiblings(path string, incoming []SiblingEntry) ([]SiblingJoin, error) {
	return u.ReceiveSiblingEntries(path, incoming, nil)
}

// ReceiveSiblingEntries is MergeSiblings for device data delivered by
// sender over the device channel: an entry describing sender itself may
// also rename it.
func (u *UnlockedSlot) ReceiveSiblingEntries(path string, incoming []SiblingEntry, sender []byte) ([]SiblingJoin, error) {
	if u.DevicesKey == nil {
		return nil, nil
	}
	var joins []SiblingJoin
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		j, changed := d.mergeSiblingEntries(incoming, false, sender)
		joins = j
		return changed || len(incoming) > 0, nil
	})
	return joins, err
}

// EndorseSibling admits the device whose own entry is peer, the first
// entry a sibling sends about itself, by signing it with this device's
// network key opened with password, then merges the rest of the
// sibling's list. Used when two devices meet directly
// (/sec-indoor-sync), each endorsing the other.
func (u *UnlockedSlot) EndorseSibling(path, password string, entries []SiblingEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		peer := entries[0]
		if !validHeartbeat(peer, peer.DevicePub) {
			return false, errors.New(i18n.T("keystore.err_sibling_entry_invalid"))
		}
		en, err := endorse(signer, d.DeviceID, peer)
		if err != nil {
			return false, err
		}
		peer.Endorsements = append(append([]Endorsement(nil), peer.Endorsements...), en)
		d.mergeSiblingEntries(append([]SiblingEntry{peer}, entries[1:]...), false, peer.DeviceID)
		return true, nil
	})
}
