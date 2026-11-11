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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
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
		if !sb.Blob.InChain(s.DeviceID) && !hasID(sb.Acks, s.DeviceID) {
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

// EmitUpdate seals payload, the open identity's state, under its root
// and stores it as a new blob for every sibling. emitted is false
// without siblings.
func (u *UnlockedSlot) EmitUpdate(path string, payload []byte) (emitted bool, err error) {
	root := u.Identity.IdentityPrivKey()
	if len(root) == 0 {
		return false, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if len(d.Siblings) == 0 {
			return false, nil
		}
		counter := d.BlobCounter + 1
		content, err := devchan.SealUpdate(root.Seed(), d.DeviceID, counter, payload)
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
	return emitted, err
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
		key := hex.EncodeToString(b.EmitterID)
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
}

// TryUpdates tries every stored blob of a sibling the open identity has
// not tried yet under its root, and the previous one during a root
// rotation, leaving its opaque mark on each whether it opens or not.
// Returns the ones that opened, oldest first.
func (u *UnlockedSlot) TryUpdates(path string) ([]Update, error) {
	if u.Identity.IsDuress {
		return nil, nil
	}
	var roots [][]byte
	if k := u.Identity.IdentityPrivKey(); len(k) > 0 {
		roots = append(roots, k.Seed())
	}
	if k := u.Identity.OldIdentityPrivKeyForRotation(); len(k) > 0 {
		roots = append(roots, k.Seed())
	}
	var out []Update
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		changed := false
		for i := range d.Blobs {
			b := d.Blobs[i].Blob
			if bytes.Equal(b.EmitterID, d.DeviceID) {
				continue
			}
			mark := blobMark(u.Ki, b.ID())
			if hasID(d.Blobs[i].Marks, mark) {
				continue
			}
			d.Blobs[i].Marks = append(d.Blobs[i].Marks, mark)
			changed = true
			for _, r := range roots {
				if p, ok := devchan.OpenUpdate(r, b); ok {
					out = append(out, Update{EmitterID: b.EmitterID, Counter: b.Counter, Ts: b.Ts, Payload: p})
					break
				}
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
func wasSeen(last map[string]uint64, above map[string][]uint64, key string, c uint64) bool {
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
func (d *DeviceSection) markSeen(key string, c uint64) {
	if d.LastBlob == nil {
		d.LastBlob = map[string]uint64{}
	}
	if d.SeenAbove == nil {
		d.SeenAbove = map[string][]uint64{}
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

// SetUpdateHash records h as the hash of the identity state last sent
// to, or received from, the siblings.
func (ks *Keystore) SetUpdateHash(h []byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.UpdateHash = append([]byte(nil), h...)
}
