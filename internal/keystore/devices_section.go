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
	"encoding/json"
	"errors"
	"strings"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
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
	// DeviceKey is the file device key (keymodel.DeviceKey bytes): it
	// signs this device's entry, signs of life and messages on the
	// device channel, and opens what siblings seal to this device.
	// Distinct from the device key of each identity.
	DeviceKey []byte `json:"device_key"`
	// NetIssued is when this device's network entry was created, in
	// nanoseconds, part of what the members' network keys endorse: among
	// members that can enter the network, the one issued first enters
	// first (keymodel.BuildNetwork).
	NetIssued int64 `json:"net_issued"`
	// Siblings lists the other devices of the sibling network, never
	// this one.
	Siblings []SiblingEntry `json:"siblings,omitempty"`
	// NetOrder lists the DeviceIDs of the network members, itself and
	// the detached ones included; the first is the founder of the
	// network, valid alone (keymodel.BuildNetwork). The other positions
	// do not change any state.
	NetOrder [][]byte `json:"net_order,omitempty"`
	// CodeConfirmed lists the siblings this device confirmed with the
	// code shown on their screen: the one confirmation of a device, which
	// this device also signs, with its key for each identity, in every
	// identity whose card of that sibling it holds
	// (EndorseCodeConfirmed). Never a confirmation because a device is
	// valid in the network.
	CodeConfirmed [][]byte `json:"code_confirmed,omitempty"`
	// BlobCounter is the counter of the last blob this device emitted.
	BlobCounter uint64 `json:"blob_counter,omitempty"`
	// LastBlob holds, per emitter (hex DeviceID), the counter up to which
	// every blob was received; SeenAbove the counters received beyond it.
	// A received counter not among Blobs is a blob already dropped.
	LastBlob  map[shared.HexKey]uint64   `json:"last_blob,omitempty"`
	SeenAbove map[shared.HexKey][]uint64 `json:"seen_above,omitempty"`
	// Blobs are the identity updates, real or empty, this device holds
	// until each is relayed and tried by every real identity, or
	// expires.
	Blobs []StoredBlob `json:"blobs,omitempty"`
	// UpdateSize is the content length of the last real update this
	// device emitted, the length of its empty ones.
	UpdateSize int `json:"update_size,omitempty"`
	// UpdateEnvelopes is the number of envelopes of the last real update
	// this device emitted: empty updates carry the same.
	UpdateEnvelopes int `json:"update_envelopes,omitempty"`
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
	// key (keymodel.HybridSigner seed) sealed under Argon2id(device
	// network password); NetKey is its public half, carried in this
	// device's sibling entry.
	NetKeySalt   []byte             `json:"net_key_salt,omitempty"`
	NetKeyNonce  []byte             `json:"net_key_nonce,omitempty"`
	NetKeySealed []byte             `json:"net_key_sealed,omitempty"`
	NetKey       keymodel.HybridPub `json:"net_key"`
	// OwnEndorsements are the endorsements of this device's own entry
	// it carries itself: the invitation of the backup it was born from,
	// and the endorsements siblings gave it.
	OwnEndorsements []keymodel.Endorsement `json:"own_endorsements,omitempty"`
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
	// DetachOrders are the detaches asked and not yet confirmed by the
	// network threshold, kept to be confirmed and relayed.
	DetachOrders []NetProof `json:"detach_orders,omitempty"`
	// Invites are the backups' invitations this device made or had
	// announced, with the time each arrived (backup_announce.go).
	Invites []InviteSeen `json:"invites,omitempty"`
	// RefusedJoins are the devices to confirm born from a backup that
	// the user refused on this device.
	RefusedJoins [][]byte `json:"refused_joins,omitempty"`
	// Returned are the siblings back after a silence that the user has
	// not answered about yet (ReturnedAsks).
	Returned []Returned `json:"returned,omitempty"`
	// LeaveCode is the leave code of this device's latest exit from a
	// network, to type on a former sibling (keymodel.LeaveCode).
	LeaveCode string `json:"leave_code,omitempty"`
	// Left are the former siblings that left the network on their own
	// and that the user has not answered about yet (LeftAsks).
	Left []LeftNetwork `json:"left,omitempty"`
	// SelfDestroyed are the siblings that announced their own
	// destruction, with its reason and time (SelfDestroyedOf).
	SelfDestroyed []SelfDestroyed `json:"self_destroyed,omitempty"`
	// DuressSeen are the siblings this device itself saw running their
	// decoy identity with their device service silent (NoteDuressSeen).
	DuressSeen [][]byte `json:"duress_seen,omitempty"`
	// Seized are the siblings the user marked lost or seized with one
	// identity, with the time given: the other identities they hosted
	// take the same procedure (SeizedAsks).
	Seized []SeizedMark `json:"seized,omitempty"`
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
	// Device is the public half of the sibling's file device key; its
	// Ed25519 half also gives the address of its device hidden service.
	Device keymodel.DevicePub `json:"device"`
	// DuressPub and DuressX are the signing and X25519 public keys of
	// the device key of the sibling's duress identity, which give the
	// address of its hidden service; DuressSig is the sibling's
	// device-key signature over them (duressMsg).
	DuressPub []byte             `json:"duress_pub"`
	DuressX   []byte             `json:"duress_x,omitempty"`
	DuressSig keymodel.HybridSig `json:"duress_sig"`
	// LastSeen is the sibling's latest sign of life, generated by the
	// sibling itself and signed with its device key (LastSeenSig, see
	// heartbeatMsg), so an intermediate device can relay it but never
	// forge or refresh it.
	LastSeen    time.Time          `json:"last_seen,omitempty"`
	LastSeenSig keymodel.HybridSig `json:"last_seen_sig"`
	// NetKey is the public half of the sibling's network key, which
	// signs its detach, remote_nuke and alert, and the entries it
	// admits; Issued is when the entry was created. The members'
	// endorsements cover Device, NetKey and Issued
	// (keymodel.MemberMsg).
	NetKey keymodel.HybridPub `json:"net_key"`
	Issued int64              `json:"issued"`
	// Endorsements are the network-key endorsements of the members that
	// let the sibling in, directly or through an invitation; the
	// network graph decides whether they are enough (keymodel.Graph).
	Endorsements []keymodel.Endorsement `json:"endorsements,omitempty"`
	// Admitted is when this device took the entry, on its own clock:
	// the start of the silence of a sibling never heard from. Never
	// sent.
	Admitted time.Time `json:"admitted,omitempty"`
	// Pos, only in the sender's own entry of a sync list, is the
	// sender's position among the members it lists (adoptOrder).
	Pos int `json:"pos,omitempty"`
	// Silent marks, on this device only, a sibling silent for longer
	// than sibling_detach_after: nobody waits for it until it gives a
	// sign of life again (MarkSilentSiblings). Never sent.
	Silent bool `json:"silent,omitempty"`
}

// newDeviceSection returns the devices section of a new file, with
// deviceID and label and a freshly generated file device key.
func newDeviceSection(deviceID []byte, label string) (DeviceSection, error) {
	k, err := keymodel.GenerateDeviceKey()
	if err != nil {
		return DeviceSection{}, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	return DeviceSection{
		DeviceID:    append([]byte(nil), deviceID...),
		DeviceLabel: label,
		DeviceKey:   k.Bytes(),
		NetIssued:   time.Now().UTC().UnixNano(),
		NetOrder:    [][]byte{append([]byte(nil), deviceID...)},
	}, nil
}

// fileDevice returns the file device key.
func (d DeviceSection) fileDevice() (*keymodel.DeviceKey, error) {
	k, err := keymodel.DeviceKeyFromBytes(d.DeviceKey)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return k, nil
}

// DevicePrivKey returns the Ed25519 private half of the file device key,
// which gives the address of the device hidden service; nil if absent.
func (d DeviceSection) DevicePrivKey() ed25519.PrivateKey {
	k, err := d.fileDevice()
	if err != nil {
		return nil
	}
	return k.Signer().Ed25519()
}

// DevicePub returns the public half of the file device key.
func (d DeviceSection) DevicePub() (keymodel.DevicePub, bool) {
	k, err := d.fileDevice()
	if err != nil {
		return keymodel.DevicePub{}, false
	}
	return k.Public(), true
}

// MemberID is the sibling network ID of this device: the ID of its file
// device key.
func (d DeviceSection) MemberID() keymodel.KeyID {
	p, _ := d.DevicePub()
	return p.ID()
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
// slot. The name is trimmed and cannot be empty.
func (u *UnlockedSlot) SaveDeviceLabel(path, label string) error {
	label = strings.TrimSpace(label)
	if label == "" {
		return errors.New(i18n.T("keystore.err_device_label_empty"))
	}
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
func ownSiblingEntry(d DeviceSection, duressPub, duressX []byte, now time.Time) (SiblingEntry, error) {
	k, err := d.fileDevice()
	if err != nil {
		return SiblingEntry{}, err
	}
	now = now.UTC()
	return SiblingEntry{
		DeviceID:     append([]byte(nil), d.DeviceID...),
		Label:        d.DeviceLabel,
		Device:       k.Public(),
		DuressPub:    append([]byte(nil), duressPub...),
		DuressX:      append([]byte(nil), duressX...),
		DuressSig:    k.Sign(duressMsg(d.DeviceID, duressPub, duressX)),
		LastSeen:     now,
		LastSeenSig:  k.Sign(heartbeatMsg(d.DeviceID, now)),
		NetKey:       d.NetKey,
		Issued:       d.NetIssued,
		Endorsements: append([]keymodel.Endorsement(nil), d.OwnEndorsements...),
	}, nil
}

// heartbeatMsg is the message signed for a sign of life: label,
// DeviceID length and bytes, then the timestamp in RFC 3339 with
// nanoseconds.
func heartbeatMsg(deviceID []byte, ts time.Time) []byte {
	msg := []byte("neutrino-heartbeat-v2")
	msg = append(msg, byte(len(deviceID)))
	msg = append(msg, deviceID...)
	return append(msg, ts.UTC().Format(time.RFC3339Nano)...)
}

// duressMsg is the message a device signs over the keys of its duress
// identity's hidden service.
func duressMsg(deviceID, duressPub, duressX []byte) []byte {
	msg := []byte("neutrino-sibling-duress-v1")
	for _, f := range [][]byte{deviceID, duressPub, duressX} {
		msg = appendField(msg, f)
	}
	return msg
}

// validHeartbeat reports whether e.LastSeenSig signs e.LastSeen for
// e.DeviceID under dev.
func validHeartbeat(e SiblingEntry, dev keymodel.DevicePub) bool {
	if e.LastSeen.IsZero() || !dev.Valid() {
		return false
	}
	return dev.Verify(heartbeatMsg(e.DeviceID, e.LastSeen), e.LastSeenSig)
}

// validDuress reports whether e's duress keys are signed by its device.
func validDuress(e SiblingEntry) bool {
	return e.Device.Valid() && e.Device.Verify(duressMsg(e.DeviceID, e.DuressPub, e.DuressX), e.DuressSig)
}

// Heartbeat is a sign of life: the sender's DeviceID and a timestamp
// signed with its device key, nothing else.
type Heartbeat struct {
	DeviceID []byte             `json:"device_id"`
	Ts       time.Time          `json:"ts"`
	Sig      keymodel.HybridSig `json:"sig"`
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
	k, err := d.fileDevice()
	if err != nil {
		return Heartbeat{}, false, err
	}
	now := time.Now().UTC()
	return Heartbeat{
		DeviceID: append([]byte(nil), d.DeviceID...),
		Ts:       now,
		Sig:      k.Sign(heartbeatMsg(d.DeviceID, now)),
	}, true, nil
}

// ReceiveHeartbeat records hb as the latest sign of life of the sibling
// it names, if that sibling is known, the signature verifies under its
// device key and hb is newer than the one held. Reports whether it was
// recorded, and whether a silent sibling came back with it (comeBack);
// the file is written only then. A no-op for a duress session.
func (u *UnlockedSlot) ReceiveHeartbeat(path string, hb Heartbeat) (recorded, back bool, err error) {
	if u.DevicesKey == nil {
		return false, false, nil
	}
	u.Container.mu.Lock()
	defer u.Container.mu.Unlock()
	if u.obliterated {
		return false, false, errSlotObliterated
	}
	d, size, err := openDevicesSection(u.DevicesKey, u.Container.Devices)
	if err != nil {
		return false, false, err
	}
	i, ok := d.siblingIndex(hb.DeviceID)
	if !ok {
		return false, false, nil
	}
	cur := &d.Siblings[i]
	in := SiblingEntry{DeviceID: hb.DeviceID, LastSeen: hb.Ts, LastSeenSig: hb.Sig}
	if !hb.Ts.After(cur.LastSeen) || !validHeartbeat(in, cur.Device) {
		return false, false, nil
	}
	back = d.seen(i, hb.Ts, hb.Sig)
	sec, _, err := sealDevicesSection(u.DevicesKey, d, size)
	if err != nil {
		return false, false, err
	}
	u.Container.Devices = sec
	return true, back, WriteSlotContainer(path, u.Container)
}

// SiblingSyncEntries returns this device's own entry followed by every
// known sibling in the order this device learned of them, the list sent
// to another device of the sibling network. A device that has no
// siblings yet takes that order (adoptOrder), so it holds the network as
// its members do. ok is false for a duress session.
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
	own, err := ownSiblingEntry(d, duress.modelServicePub().Sign, duress.modelServicePub().X, time.Now().UTC())
	if err != nil {
		return nil, false, err
	}
	own.Pos = d.ownPos()
	out := []SiblingEntry{own}
	for _, id := range d.NetOrder {
		if i, ok := d.siblingIndex(id); ok {
			out = append(out, d.Siblings[i])
		}
	}
	for _, sib := range d.Siblings {
		if !hasID(d.NetOrder, sib.DeviceID) {
			out = append(out, sib)
		}
	}
	return out, true, nil
}

// ownPos is the position of this device among the members in NetOrder
// that are not detached.
func (d DeviceSection) ownPos() int {
	n := 0
	for _, id := range d.NetOrder {
		if bytes.Equal(id, d.DeviceID) {
			return n
		}
		if !d.isDetached(id) {
			n++
		}
	}
	return n
}

// adoptOrder makes a device with no siblings yet, joining a sender that
// has some, hold the network in the order list gives (a sender's SiblingSyncEntries: the sender first, at
// position Pos among the others), followed by itself unless the list
// already names it: the order the members it joins already hold. force
// takes the order of a sender alone too: the device whose backup this
// one was born from.
func (d *DeviceSection) adoptOrder(list []SiblingEntry, force bool) {
	if len(d.Siblings) > 0 || len(list) == 0 || (len(list) < 2 && !force) {
		// Two devices alone meet as equals: each keeps itself first.
		return
	}
	rest := list[1:]
	pos := list[0].Pos
	if pos < 0 || pos > len(rest) {
		pos = len(rest)
	}
	var order [][]byte
	for i, e := range rest {
		if i == pos {
			order = append(order, append([]byte(nil), list[0].DeviceID...))
		}
		order = append(order, append([]byte(nil), e.DeviceID...))
	}
	if pos == len(rest) {
		order = append(order, append([]byte(nil), list[0].DeviceID...))
	}
	out := [][]byte{}
	for _, id := range order {
		if !hasID(out, id) {
			out = append(out, id)
		}
	}
	if !hasID(out, d.DeviceID) {
		out = append(out, append([]byte(nil), d.DeviceID...))
	}
	d.NetOrder = out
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
// device itself and any detached device. A new entry is taken when one
// of its endorsements comes from a member already known, unless trusted:
// it enters the network graph valid or to confirm, the graph decides
// (keymodel.BuildNetwork). One endorsed only by devices not known yet
// waits in PendingEntries and is retried once another entry is taken; an
// entry whose signatures do not verify is dropped. A known entry keeps
// its keys and takes the endorsements that verify and it lacks, and its
// label only from sender, the device the entry describes. Every new or
// changed entry is queued for delivery to every sibling, and a new
// sibling gets the data of every device this one knows.
func (d *DeviceSection) mergeSiblingEntries(incoming []SiblingEntry, trusted bool, sender []byte) (joins []SiblingJoin, backs [][]byte, changed bool) {
	pending := append(append([]SiblingEntry(nil), incoming...), d.PendingEntries...)
	d.PendingEntries = nil
	now := time.Now().UTC()
	for {
		var later []SiblingEntry
		progress := false
		for _, in := range pending {
			in.Pos, in.Silent = 0, false
			if bytes.Equal(in.DeviceID, d.DeviceID) {
				// This device's own entry, back from a sibling: the
				// endorsements the members gave it.
				if dev, ok := d.DevicePub(); ok && in.Device.ID() == dev.ID() && d.addEndorsements(&d.OwnEndorsements, dev.ID(), in.Endorsements) {
					d.queueEntry(d.DeviceID)
					changed = true
				}
				continue
			}
			if len(in.DeviceID) == 0 || d.isDetached(in.DeviceID) || !in.Device.Valid() || !validDuress(in) {
				continue
			}
			if i, ok := d.siblingIndex(in.DeviceID); ok {
				upd, back := d.updateSibling(i, in, bytes.Equal(sender, in.DeviceID))
				if upd {
					d.queueEntry(in.DeviceID)
					changed = true
				}
				if back {
					backs = append(backs, append([]byte(nil), in.DeviceID...))
					changed = true
				}
				continue
			}
			g := d.network(now)
			if !trusted && !d.endorsedByKnown(g, in) {
				later = append(later, in)
				continue
			}
			if err := g.AddMember(memberCert(in), now.Unix()); err != nil {
				continue
			}
			if !validHeartbeat(in, in.Device) {
				in.LastSeen, in.LastSeenSig = time.Time{}, keymodel.HybridSig{}
			}
			in.Admitted = now
			d.Siblings = append(d.Siblings, in)
			if !hasID(d.NetOrder, in.DeviceID) {
				d.NetOrder = append(d.NetOrder, append([]byte(nil), in.DeviceID...))
			}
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
			return joins, backs, changed
		}
		pending = later
	}
}

// endorsedByKnown reports whether one of in's endorsements comes from a
// member of g.
func (d DeviceSection) endorsedByKnown(g *keymodel.Graph, in SiblingEntry) bool {
	for _, e := range in.Endorsements {
		if _, ok := g.NetKeyOf(e.Signer); ok {
			return true
		}
	}
	return false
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
// e: the signer of its first endorsement known here (the invitation's
// issuer for an endorsement by invitation).
func (d DeviceSection) presenterOf(e SiblingEntry) string {
	for _, en := range e.Endorsements {
		if en.Signer == d.MemberID() {
			return d.DeviceLabel
		}
		for _, sib := range d.Siblings {
			if sib.Device.ID() == en.Signer {
				if sib.Label != "" {
					return sib.Label
				}
				return hex.EncodeToString(sib.DeviceID)
			}
		}
	}
	return ""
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
// describes), and the endorsements that verify in the network graph and
// the entry does not carry yet. Its keys never change. Reports whether
// the data sent to other devices changed (label or endorsements).
func (d *DeviceSection) updateSibling(i int, in SiblingEntry, fromSelf bool) (changed, back bool) {
	cur := &d.Siblings[i]
	if in.LastSeen.After(cur.LastSeen) && validHeartbeat(in, cur.Device) {
		back = d.seen(i, in.LastSeen, in.LastSeenSig)
	}
	if fromSelf && in.Label != cur.Label {
		cur.Label = in.Label
		changed = true
	}
	if d.addEndorsements(&cur.Endorsements, cur.Device.ID(), in.Endorsements) {
		changed = true
	}
	return changed, back
}

// seen records ts, signed by sig, as the latest sign of life of the
// sibling at index i, however it arrived (its own heartbeat or device
// data relayed by another device), and ends its silence (comeBack),
// keeping the return for the question to the user. Reports whether it
// came back.
func (d *DeviceSection) seen(i int, ts time.Time, sig keymodel.HybridSig) bool {
	cur := &d.Siblings[i]
	silentSince := cur.SilentSince()
	cur.LastSeen, cur.LastSeenSig = ts.UTC(), sig
	if !d.comeBack(i) {
		return false
	}
	d.keepReturned(Returned{DeviceID: append([]byte(nil), cur.DeviceID...), Since: silentSince, At: time.Now().UTC()})
	return true
}

// addEndorsements adds to *have the endorsements of in, for member
// target, that verify in the network graph and are not there yet.
func (d *DeviceSection) addEndorsements(have *[]keymodel.Endorsement, target keymodel.KeyID, in []keymodel.Endorsement) bool {
	changed := false
	for _, en := range in {
		dup := false
		for _, x := range *have {
			if x.Signer == en.Signer && (x.Invite == nil) == (en.Invite == nil) {
				dup = true
				break
			}
		}
		if dup || d.network(time.Now()).AddMemberEndorsement(target, en) != nil {
			continue
		}
		*have = append(*have, en)
		changed = true
	}
	return changed
}

// MergeSiblings merges incoming, relayed device data, into the file's
// devices section (mergeSiblingEntries, no label from relayed data) and
// writes the file if anything changed. Returns the devices that entered
// the sibling list and the silent siblings it brought back. A no-op for
// a duress session.
func (u *UnlockedSlot) MergeSiblings(path string, incoming []SiblingEntry) ([]SiblingJoin, [][]byte, error) {
	return u.ReceiveSiblingEntries(path, incoming, nil)
}

// ReceiveSiblingEntries is MergeSiblings for device data delivered by
// sender over the device channel: an entry describing sender itself may
// also rename it. Also returns the silent siblings brought back.
func (u *UnlockedSlot) ReceiveSiblingEntries(path string, incoming []SiblingEntry, sender []byte) ([]SiblingJoin, [][]byte, error) {
	if u.DevicesKey == nil {
		return nil, nil, nil
	}
	var joins []SiblingJoin
	var backs [][]byte
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		j, b, changed := d.mergeSiblingEntries(incoming, false, sender)
		joins, backs = j, b
		return changed || len(incoming) > 0, nil
	})
	return joins, backs, err
}

// EndorseSibling admits the device whose own entry is peer, the first
// entry a sibling sends about itself, by signing it with this device's
// network key opened with password, with no code, then merges the rest
// of the sibling's list: a device with no siblings yet takes the
// sibling's order of the network first. Returns the silent siblings the
// merge brought back.
func (u *UnlockedSlot) EndorseSibling(path, password string, entries []SiblingEntry) ([][]byte, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	var backs [][]byte
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		peer := entries[0]
		if !validHeartbeat(peer, peer.Device) {
			return false, errors.New(i18n.T("keystore.err_sibling_entry_invalid"))
		}
		d.adoptOrder(entries, false)
		c := memberCert(peer)
		c.EndorseMember(d.MemberID(), signer)
		peer.Endorsements = c.Endorsements
		if i, ok := d.siblingIndex(peer.DeviceID); ok {
			d.addEndorsements(&d.Siblings[i].Endorsements, peer.Device.ID(), peer.Endorsements)
			d.queueEntry(peer.DeviceID)
		}
		_, backs, _ = d.mergeSiblingEntries(append([]SiblingEntry{peer}, entries[1:]...), false, peer.DeviceID)
		return true, nil
	})
	return backs, err
}
