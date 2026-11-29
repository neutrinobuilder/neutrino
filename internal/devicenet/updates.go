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

package devicenet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/devchan"
	"neutrino/internal/keystore"
	"neutrino/internal/podrevoke"
)

// updateGather is how long, after a write of the open identity's slot,
// further writes are gathered before its state is compared with the one
// last sent, so an operation made of several writes yields one update.
const updateGather = 2 * time.Second

// updateCheckInterval is how often the open identity's state is compared
// with the one last sent even with no write signalled.
const updateCheckInterval = 20 * time.Second

// Empty updates: the wait after each blob is random between emptyMin and
// W; W starts at emptyWMax, stays within [emptyWMin, emptyWMax], drops
// by emptyWDown after each real update, applied after 1 to 3 blobs, and
// grows by emptyWUp after each empty one.
const (
	emptyMin   = 72 * time.Hour
	emptyWMin  = 84 * time.Hour
	emptyWMax  = 120 * time.Hour
	emptyWDown = 0.90
	emptyWUp   = 1.05
)

// randDuration returns a uniformly random duration in [0, n).
func randDuration(n time.Duration) time.Duration {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return n / 2
	}
	return time.Duration(v.Int64())
}

// stateHash returns the hash of the open identity's update state, ok
// false if it is not available.
func (dc *Channel) stateHash() ([]byte, []byte, bool) {
	state, ok := dc.UpdateState()
	if !ok {
		return nil, nil, false
	}
	h := sha256.Sum256(state)
	return state, h[:], true
}

func (dc *Channel) savedCh() chan struct{} {
	dc.savedOnce.Do(func() { dc.saved = make(chan struct{}, 1) })
	return dc.saved
}

// Saved signals a write of the open identity's slot: runUpdates
// compares its state with the one last sent right after updateGather.
func (dc *Channel) Saved() {
	select {
	case dc.savedCh() <- struct{}{}:
	default:
	}
}

// runUpdates sends the open identity's state to the siblings as soon as
// it changed, updateGather after a write of its slot (Saved) or at the
// latest at the next updateCheckInterval, and sends it again, unchanged,
// once half of UpdateExpiry passed since the last emission; until ctx
// is done.
func (dc *Channel) runUpdates(ctx context.Context) {
	saved := dc.savedCh()
	for {
		select {
		case <-ctx.Done():
			return
		case <-saved:
			select {
			case <-ctx.Done():
				return
			case <-time.After(updateGather):
			}
			select {
			case <-saved:
			default:
			}
		case <-time.After(updateCheckInterval):
		}
		dc.checkUpdate()
	}
}

// checkUpdate emits the open identity's state when it differs from the
// one last sent or received, or when half of UpdateExpiry passed since
// this device last emitted it.
func (dc *Channel) checkUpdate() {
	dc.updMu.Lock()
	defer dc.updMu.Unlock()
	if dc.withdrawing.Load() {
		return
	}
	force := dc.adoptRotations()
	if dc.emitRotations() {
		force = true
	}
	// A device that just became a recipient (confirmed, or readmitted)
	// gets the whole state at once, however many updates it missed.
	if dc.Session.Identity.UpdateRecipientsGrew() || dc.forceUpdate.Swap(false) {
		force = true
	}
	state, h, ok := dc.stateHash()
	if !ok {
		return
	}
	changed := force || !bytes.Equal(h, dc.Session.Identity.UpdateHashValue())
	stale := false
	if dc.UpdateExpiry != nil {
		if exp := dc.UpdateExpiry(); exp > 0 {
			stale = time.Since(dc.Session.Identity.UpdateEmittedAtValue()) > exp/2
		}
	}
	if changed || stale {
		dc.emitUpdate(state, h)
	}
}

// emitUpdate sends state, whose hash is h, to the siblings as an
// identity update and records h on the identity.
func (dc *Channel) emitUpdate(state, h []byte) {
	emitted, err := dc.Session.EmitUpdate(dc.KsPath, state)
	if err != nil {
		client.Dbg("device channel: identity update: %v", err)
		return
	}
	if !emitted {
		return
	}
	dc.Session.Identity.SetUpdateHash(h)
	dc.Session.Identity.SetUpdateEmittedAt(time.Now().UTC())
	if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
		client.Dbg("device channel: identity update: %v", err)
	}
	dc.afterBlob(true)
	dc.Wake()
}

// tryUpdates opens the stored updates the open identity has not tried
// yet and applies the ones meant for it. When no local change was
// pending, the merged state is recorded as already sent, so applying an
// update never sends it back.
func (dc *Channel) tryUpdates() {
	dc.updMu.Lock()
	defer dc.updMu.Unlock()
	force := dc.adoptRotations()
	ups, err := dc.Session.TryUpdates(dc.KsPath)
	if err != nil {
		client.Dbg("device channel: identity updates: %v", err)
	}
	if dc.ackRotations(ups) {
		force = true
	}
	if force {
		defer dc.emitCurrent()
	}
	if len(ups) == 0 || dc.ApplyUpdates == nil || dc.UpdateState == nil {
		return
	}
	_, before, ok := dc.stateHash()
	inSync := ok && bytes.Equal(before, dc.Session.Identity.UpdateHashValue())
	dc.ApplyUpdates(ups)
	if !inSync {
		return
	}
	if _, after, ok := dc.stateHash(); ok {
		dc.Session.Identity.SetUpdateHash(after)
		if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
			client.Dbg("device channel: identity updates: %v", err)
		}
	}
}

// adoptRotations adopts, one after the other, the root rotations stored
// for the open identity (each signed with the root it replaces, so the
// identity moves forward one rotation at a time), records that their
// emitters hold the new root, and makes every blob tried again under it.
// Reports whether any root was adopted. The caller holds updMu.
func (dc *Channel) adoptRotations() bool {
	if dc.AdoptRoot == nil {
		return false
	}
	adopted := false
	for {
		rots := dc.Session.OpenRootRotations()
		if len(rots) == 0 {
			break
		}
		r := rots[0]
		if err := dc.AdoptRoot(r); err != nil {
			client.Dbg("device channel: root rotation: %v", err)
			break
		}
		adopted = true
		if dc.Session.Identity.AckRootRotationDevice(r.EmitterID) {
			if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
				client.Dbg("device channel: root rotation: %v", err)
			}
		}
		if err := dc.Session.ForgetOwnBlobMarks(dc.KsPath); err != nil {
			client.Dbg("device channel: root rotation: %v", err)
		}
	}
	return adopted
}

// ackRotations records, during a root rotation, every emitter of an
// update that opened with the current root as holding the new root.
// Reports whether any device was recorded. The caller holds updMu.
func (dc *Channel) ackRotations(ups []keystore.Update) bool {
	acked := false
	for _, up := range ups {
		if up.Current && dc.Session.Identity.AckRootRotationDevice(up.EmitterID) {
			acked = true
		}
	}
	if acked {
		if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
			client.Dbg("device channel: root rotation: %v", err)
		}
	}
	return acked
}

// emitRotations stores the rotation blobs still owed to the devices
// pending for the open identity's root rotation and, when any was
// stored, emits the identity's state under the new root right after,
// so every device that adopts it confirms with its own next update.
// Reports whether any blob was stored. The caller holds updMu.
func (dc *Channel) emitRotations() bool {
	n, err := dc.Session.EmitRootRotations(dc.KsPath)
	if err != nil {
		client.Dbg("device channel: root rotation: %v", err)
	}
	return n > 0
}

// emitCurrent emits the open identity's state as it is, changed or not.
// The caller holds updMu.
func (dc *Channel) emitCurrent() {
	if dc.UpdateState == nil || dc.withdrawing.Load() {
		return
	}
	if state, h, ok := dc.stateHash(); ok {
		dc.emitUpdate(state, h)
	}
}

// deliverUpdates sends sibling s, each in its own connection, the
// identity updates it neither relayed nor acknowledged, recording each
// acknowledgement.
func (dc *Channel) deliverUpdates(ctx context.Context, self devchan.Self, s keystore.SiblingEntry) {
	for _, b := range dc.Session.UpdatesFor(s.DeviceID) {
		raw, err := json.Marshal(deviceMsg{Type: msgUpdate, Blob: &b})
		if err != nil {
			continue
		}
		reply, err := dc.exchangeWith(ctx, self, s, raw)
		if err != nil {
			return
		}
		var m deviceMsg
		if json.Unmarshal(reply, &m) != nil || m.Type != msgUpdateAck || m.Ack == nil {
			continue
		}
		if err := dc.Session.AckUpdate(dc.KsPath, s.DeviceID, b, *m.Ack); err != nil {
			client.Dbg("device channel: identity update ack: %v", err)
		}
	}
}

// pruneUpdates drops the identity updates expired or done on this
// device.
func (dc *Channel) pruneUpdates() {
	if dc.UpdateExpiry == nil {
		return
	}
	if err := dc.Session.PruneUpdates(dc.KsPath, dc.UpdateExpiry()); err != nil {
		client.Dbg("device channel: identity updates: %v", err)
	}
}

func (dc *Channel) emptyResetCh() chan struct{} {
	dc.emptyOnce.Do(func() { dc.emptyReset = make(chan struct{}, 1) })
	return dc.emptyReset
}

// afterBlob adjusts W after a blob of this device, real or empty, and
// schedules the next empty update.
func (dc *Channel) afterBlob(real bool) {
	dc.emptyMu.Lock()
	if dc.emptyW == 0 {
		dc.emptyW = emptyWMax
	}
	left := dc.emptyPending[:0]
	for _, n := range dc.emptyPending {
		if n <= 1 {
			dc.emptyW = time.Duration(float64(dc.emptyW) * emptyWDown)
			continue
		}
		left = append(left, n-1)
	}
	dc.emptyPending = left
	if real {
		dc.emptyPending = append(dc.emptyPending, 1+int(randDuration(3)))
	} else {
		dc.emptyW = time.Duration(float64(dc.emptyW) * emptyWUp)
	}
	dc.emptyW = min(max(dc.emptyW, emptyWMin), emptyWMax)
	dc.emptyMu.Unlock()
	dc.scheduleEmpty()
}

// scheduleEmpty stores the instant of the next empty update, random
// between emptyMin and W from now, and wakes runEmpty.
func (dc *Channel) scheduleEmpty() time.Time {
	dc.emptyMu.Lock()
	if dc.emptyW == 0 {
		dc.emptyW = emptyWMax
	}
	w := dc.emptyW
	dc.emptyMu.Unlock()
	at := time.Now().Add(emptyMin + randDuration(w-emptyMin))
	if err := dc.Session.ScheduleEmptyUpdate(dc.KsPath, at); err != nil {
		client.Dbg("device channel: empty update: %v", err)
	}
	select {
	case dc.emptyResetCh() <- struct{}{}:
	default:
	}
	return at
}

// runEmpty sends an empty update at the stored instant, then schedules
// the next one, until ctx is done.
func (dc *Channel) runEmpty(ctx context.Context) {
	reset := dc.emptyResetCh()
	for {
		next := dc.Session.NextEmptyUpdate()
		if next.IsZero() {
			next = dc.scheduleEmpty()
			<-reset
		}
		select {
		case <-ctx.Done():
			return
		case <-reset:
			continue
		case <-time.After(time.Until(next)):
		}
		fallback := 0
		if state, ok := dc.UpdateState(); ok {
			fallback = keystore.SealedUpdateSize(len(state))
		}
		emitted, err := dc.Session.EmitEmptyUpdate(dc.KsPath, fallback)
		if err != nil {
			client.Dbg("device channel: empty update: %v", err)
		}
		if emitted {
			dc.Wake()
			dc.afterBlob(false)
		} else {
			dc.scheduleEmpty()
		}
		<-reset
	}
}

// PushGraphNews sends, in the background, a graph_news knock carrying the
// news of ks's own graph to every device of every contact, retrying each
// until delivered or limit passes. The probes carry the same news later
// anyway; this only makes the contacts learn it at once.
func PushGraphNews(ctx context.Context, ks *keystore.Keystore, dial podrevoke.DialFunc, limit time.Duration) {
	targets := ks.GraphNewsTargets()
	if len(targets) == 0 || dial == nil {
		return
	}
	go func() {
		pctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		podrevoke.Deliver(pctx, dial, targets)
	}()
}

// AnswerToConfirm delivers t, the answer to a probe of a contact's
// device to confirm (keystore.DeviceKeys.OnToConfirm), retried for at
// most limit.
func AnswerToConfirm(ctx context.Context, dial podrevoke.DialFunc, t keystore.KnockTarget, limit time.Duration) {
	if dial == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	podrevoke.Deliver(pctx, dial, []keystore.KnockTarget{t})
}
