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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"sort"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

const blobMarkLabel = "neutrino-blob-mark-v1"

// blobMark is the opaque mark identity key ki leaves on blob id: only
// the same identity recognizes it.
func blobMark(ki, id []byte) []byte {
	m := hmac.New(sha256.New, ki)
	m.Write([]byte(blobMarkLabel))
	m.Write(id)
	return m.Sum(nil)
}

func hasID(ids [][]byte, id []byte) bool {
	for _, x := range ids {
		if bytes.Equal(x, id) {
			return true
		}
	}
	return false
}

// relayDone reports whether every sibling either relayed sb (chain) or
// acknowledged it to this device.
func (d DeviceSection) relayDone(sb StoredBlob) bool {
	for _, s := range d.Siblings {
		if !s.Silent && !sb.Blob.InChain(s.DeviceID) && !hasID(sb.Acks, s.DeviceID) {
			return false
		}
	}
	return true
}

// realIdentities is the number of real identities in c: every slot but
// duress and the ones still noise in d's pool.
func realIdentities(c *slotContainer, d DeviceSection) int {
	return len(c.Slots) - 1 - len(d.SlotPool.Pending)
}

// pruneBlobs drops the blobs older than expiry (none when expiry is 0)
// and the ones done on this device: emitted by it or tried by every
// real identity (real marks), and relayed to every sibling.
func (d *DeviceSection) pruneBlobs(now time.Time, expiry time.Duration, real int) bool {
	out := d.Blobs[:0]
	changed := false
	for _, sb := range d.Blobs {
		expired := expiry > 0 && now.Sub(sb.Received) > expiry
		tried := bytes.Equal(sb.Blob.EmitterID, d.DeviceID) || len(sb.Marks) >= real
		if expired || (tried && d.relayDone(sb)) {
			changed = true
			continue
		}
		out = append(out, sb)
	}
	d.Blobs = out
	return changed
}

// SealedUpdateSize is the length of the content of an update whose
// payload is n bytes long.
func SealedUpdateSize(n int) int {
	size := 256
	for size < 4+n {
		size *= 2
	}
	return 12 + size + 16
}

// emitBlob stores a new blob of this device carrying content.
func (d *DeviceSection) emitBlob(content []byte, counter uint64, now time.Time) error {
	b, err := devchan.NewBlob(d.devchanSelf(), counter, content)
	if err != nil {
		return err
	}
	d.BlobCounter = counter
	d.Blobs = append(d.Blobs, StoredBlob{Blob: b, Received: now})
	return nil
}

// EmitUpdate seals payload, the open identity's state, for the
// identity's other devices that receive its updates (UpdateRecipients)
// and stores it as a new blob for every sibling, then records the
// recipients. emitted is false without siblings.
func (u *UnlockedSlot) EmitUpdate(path string, payload []byte) (emitted bool, err error) {
	rootPub := u.Identity.IdentityPubKey()
	if len(rootPub) == 0 {
		return false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	recipients := u.Identity.UpdateRecipients()
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if len(d.Siblings) == 0 {
			return false, nil
		}
		counter := d.BlobCounter + 1
		content, err := sealForDevices(recipients, rootPub, d.DeviceID, counter, payload)
		if err != nil {
			return false, err
		}
		if err := d.emitBlob(content, counter, time.Now()); err != nil {
			return false, err
		}
		d.UpdateSize = len(content)
		emitted = true
		return true, nil
	})
	if emitted {
		u.Identity.setUpdateRecipients(recipients)
	}
	return emitted, err
}

// sealForDevices seals payload for each device of recipients: a random
// content key sealed to each device's encryption key, then the payload,
// preceded by the emitter's identity key rootPub, under that content
// key and bound to the blob emitterID/counter. Only a device among the
// recipients opens it (openForDevice).
func sealForDevices(recipients []keymodel.DevicePub, rootPub, emitterID []byte, counter uint64, payload []byte) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(recipients)))
	for _, r := range recipients {
		sealed, err := r.Seal(key)
		if err != nil {
			return nil, err
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(sealed)))
		out = append(out, sealed...)
	}
	inner, err := devchan.SealUpdate(key, emitterID, counter, append(append([]byte(nil), rootPub...), payload...))
	if err != nil {
		return nil, err
	}
	return append(out, inner...), nil
}

// openForDevice opens blob b with the identity device key k: the
// emitter's identity key and the payload. ok is false if b was not
// sealed for k.
func openForDevice(k *keymodel.DeviceKey, b devchan.Blob) (rootPub, payload []byte, ok bool) {
	c := b.Content
	if len(c) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(c))
	c = c[2:]
	var key []byte
	for i := 0; i < n; i++ {
		if len(c) < 4 {
			return nil, nil, false
		}
		l := int(binary.BigEndian.Uint32(c))
		c = c[4:]
		if l > len(c) {
			return nil, nil, false
		}
		if key == nil {
			if ck, err := k.Open(string(c[:l])); err == nil && len(ck) == 32 {
				key = ck
			}
		}
		c = c[l:]
	}
	if key == nil {
		return nil, nil, false
	}
	inner := b
	inner.Content = c
	plain, ok := devchan.OpenUpdate(key, inner)
	if !ok || len(plain) < ed25519.PublicKeySize {
		return nil, nil, false
	}
	return plain[:ed25519.PublicKeySize], plain[ed25519.PublicKeySize:], true
}

// EmitEmptyUpdate stores a new blob of random content, the length of
// the last real update this device emitted, or fallback if it emitted
// none. emitted is false without siblings.
func (u *UnlockedSlot) EmitEmptyUpdate(path string, fallback int) (emitted bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if len(d.Siblings) == 0 {
			return false, nil
		}
		size := d.UpdateSize
		if size == 0 {
			size = fallback
		}
		content := make([]byte, size)
		if _, err := rand.Read(content); err != nil {
			return false, err
		}
		if err := d.emitBlob(content, d.BlobCounter+1, time.Now()); err != nil {
			return false, err
		}
		emitted = true
		return true, nil
	})
	return emitted, err
}

// NextEmptyUpdate returns when this device sends its next empty update,
// zero if not scheduled.
func (u *UnlockedSlot) NextEmptyUpdate() time.Time {
	d, ok := u.Devices()
	if !ok {
		return time.Time{}
	}
	return d.NextEmpty
}

// ScheduleEmptyUpdate stores at as the instant of the next empty update.
func (u *UnlockedSlot) ScheduleEmptyUpdate(path string, at time.Time) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		d.NextEmpty = at.UTC()
		return true, nil
	})
}

// ReceiveUpdate stores blob b delivered by a sibling: checks the
// emitter's signatures, ignores one already received, otherwise extends
// its chain with this device. isNew reports whether it was stored.
func (u *UnlockedSlot) ReceiveUpdate(path string, b devchan.Blob) (isNew bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		emitter, ok := d.siblingPeer(b.EmitterID)
		if !ok || bytes.Equal(b.EmitterID, d.DeviceID) || !devchan.VerifyBlob(b, emitter) {
			return false, nil
		}
		key := shared.KeyOf(b.EmitterID)
		if wasSeen(d.LastBlob, d.SeenAbove, key, b.Counter) {
			return false, nil
		}
		d.markSeen(key, b.Counter)
		if !b.InChain(d.DeviceID) {
			b.Chain = append(b.Chain, append([]byte(nil), d.DeviceID...))
		}
		d.Blobs = append(d.Blobs, StoredBlob{Blob: b, Received: time.Now()})
		isNew = true
		return true, nil
	})
	return isNew, err
}

// UpdateAck returns this device's acknowledgement of b, the same
// whether b was stored, already held or not opened.
func (u *UnlockedSlot) UpdateAck(b devchan.Blob) (devchan.Ack, error) {
	d, ok := u.Devices()
	if !ok {
		return devchan.Ack{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	return devchan.NewAck(d.devchanSelf(), b)
}

// UpdatesFor returns the stored blobs sibling peerID neither relayed
// nor acknowledged.
func (u *UnlockedSlot) UpdatesFor(peerID []byte) []devchan.Blob {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	var out []devchan.Blob
	for _, sb := range d.Blobs {
		if sb.Blob.InChain(peerID) || hasID(sb.Acks, peerID) {
			continue
		}
		out = append(out, sb.Blob)
	}
	return out
}

// AckUpdate records sibling peerID's acknowledgement a of blob b,
// checked against its device keys, and drops the blobs now done.
func (u *UnlockedSlot) AckUpdate(path string, peerID []byte, b devchan.Blob, a devchan.Ack) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		peer, ok := d.siblingPeer(peerID)
		if !ok || bytes.Equal(peerID, d.DeviceID) || !devchan.VerifyAck(a, b, peer) {
			return false, nil
		}
		for i := range d.Blobs {
			if !devchan.SameBlob(d.Blobs[i].Blob, b) || hasID(d.Blobs[i].Acks, peerID) {
				continue
			}
			d.Blobs[i].Acks = append(d.Blobs[i].Acks, append([]byte(nil), peerID...))
			d.pruneBlobs(time.Now(), 0, realIdentities(u.Container, *d))
			return true, nil
		}
		return false, nil
	})
}

// PruneUpdates drops the blobs older than expiry and the ones done on
// this device.
func (u *UnlockedSlot) PruneUpdates(path string, expiry time.Duration) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		return d.pruneBlobs(time.Now(), expiry, realIdentities(u.Container, *d)), nil
	})
}

// Update is an identity update opened by the open identity.
type Update struct {
	EmitterID []byte
	Counter   uint64
	Ts        time.Time
	Payload   []byte
	// Current reports that the emitter sealed the update under the
	// identity's current root: during a root rotation, its emitter
	// already holds the new root.
	Current bool
}

// TryUpdates tries every stored blob of a valid sibling the open
// identity has not tried yet with its device key, leaving its opaque
// mark on each whether it opens or not. A blob of a sibling not valid in
// the network (to confirm) is left untried, so it opens once the
// sibling is confirmed. Returns the ones that opened, oldest first.
func (u *UnlockedSlot) TryUpdates(path string) ([]Update, error) {
	if u.Identity.IsDuress {
		return nil, nil
	}
	me, err := u.Identity.ModelDevice()
	if err != nil {
		return nil, nil
	}
	current := u.Identity.IdentityPubKey()
	states := u.SiblingStates()
	var out []Update
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		changed := false
		for i := range d.Blobs {
			b := d.Blobs[i].Blob
			if bytes.Equal(b.EmitterID, d.DeviceID) || states[string(b.EmitterID)] != SiblingValid {
				continue
			}
			mark := blobMark(u.Ki, b.ID())
			if hasID(d.Blobs[i].Marks, mark) {
				continue
			}
			d.Blobs[i].Marks = append(d.Blobs[i].Marks, mark)
			changed = true
			if rootPub, p, ok := openForDevice(me, b); ok {
				out = append(out, Update{EmitterID: b.EmitterID, Counter: b.Counter, Ts: b.Ts, Payload: p, Current: bytes.Equal(rootPub, current)})
			}
		}
		if changed {
			d.pruneBlobs(time.Now(), 0, realIdentities(u.Container, *d))
		}
		return changed, nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ts.Before(out[j].Ts) })
	return out, err
}

// wasSeen reports whether counter c of emitter key is within last or
// above.
func wasSeen(last map[shared.HexKey]uint64, above map[shared.HexKey][]uint64, key shared.HexKey, c uint64) bool {
	if c <= last[key] {
		return true
	}
	for _, v := range above[key] {
		if v == c {
			return true
		}
	}
	return false
}

// markSeen records counter c of emitter key, advancing LastBlob over
// every contiguous counter already in SeenAbove.
func (d *DeviceSection) markSeen(key shared.HexKey, c uint64) {
	if d.LastBlob == nil {
		d.LastBlob = map[shared.HexKey]uint64{}
	}
	if d.SeenAbove == nil {
		d.SeenAbove = map[shared.HexKey][]uint64{}
	}
	d.SeenAbove[key] = append(d.SeenAbove[key], c)
	for {
		next := d.LastBlob[key] + 1
		found := false
		rest := d.SeenAbove[key][:0]
		for _, v := range d.SeenAbove[key] {
			if v == next {
				found = true
				continue
			}
			rest = append(rest, v)
		}
		d.SeenAbove[key] = rest
		if !found {
			break
		}
		d.LastBlob[key] = next
	}
	if len(d.SeenAbove[key]) == 0 {
		delete(d.SeenAbove, key)
	}
}

// UpdateHashValue returns the hash of the identity state last sent to,
// or received from, the siblings.
func (ks *Keystore) UpdateHashValue() []byte {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return append([]byte(nil), ks.UpdateHash...)
}

// UpdateEmittedAtValue returns when this device last emitted the
// identity's state to the siblings, zero if never.
func (ks *Keystore) UpdateEmittedAtValue() time.Time {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.UpdateEmittedAt
}

// SetUpdateEmittedAt records t as the time this device last emitted the
// identity's state to the siblings.
func (ks *Keystore) SetUpdateEmittedAt(t time.Time) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.UpdateEmittedAt = t
}

// SetUpdateHash records h as the hash of the identity state last sent
// to, or received from, the siblings.
func (ks *Keystore) SetUpdateHash(h []byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.UpdateHash = append([]byte(nil), h...)
}

// UpdateRecipients returns the identity's other devices that receive its
// updates: valid in the own graph, so neither to confirm nor carrying a
// removal request a sibling signed, even an incomplete one.
func (ks *Keystore) UpdateRecipients() []keymodel.DevicePub {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return nil
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	var out []keymodel.DevicePub
	for id, st := range ks.ModelGraph.States(now) {
		if id == me.ID() || st != keymodel.Valid || ks.ModelGraph.Pending(id, now) {
			continue
		}
		if p, ok := ks.ModelGraph.Device(id); ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID().Less(out[j].ID()) })
	return out
}

// UpdateRecipientsGrew reports whether a device now receives the
// identity's updates that did not when the last one was emitted: a
// device just confirmed or readmitted, which needs the state at once.
func (ks *Keystore) UpdateRecipientsGrew() bool {
	now := ks.UpdateRecipients()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, p := range now {
		if !slices.Contains(ks.UpdateRecipientIDs, p.ID().String()) {
			return true
		}
	}
	return false
}

func (ks *Keystore) setUpdateRecipients(recipients []keymodel.DevicePub) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.UpdateRecipientIDs = ks.UpdateRecipientIDs[:0]
	for _, p := range recipients {
		ks.UpdateRecipientIDs = append(ks.UpdateRecipientIDs, p.ID().String())
	}
}
