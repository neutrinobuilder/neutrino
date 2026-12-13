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
	"math"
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

// Empty updates: the wait after each blob, real or empty, is random
// between emptyMin and emptyMax with a log-uniform distribution (each
// order of magnitude as likely as the others): short gaps, where real
// updates fall while the device is used, hold empty ones as often, and
// the long tail keeps the traffic low (mean about 13.5 hours).
const (
	emptyMin = time.Minute
	emptyMax = 5 * 24 * time.Hour
)

// emptyWait returns a log-uniform random wait in [emptyMin, emptyMax).
func emptyWait() time.Duration {
	const steps = 1 << 53
	u := float64(randDuration(steps)) / steps
	lo, hi := math.Log(float64(emptyMin)), math.Log(float64(emptyMax))
	return time.Duration(math.Exp(lo + u*(hi-lo)))
}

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

// runUpdates runs updateTick updateGather after a write of the open
// identity's slot (Saved) or at the latest at the next
// updateCheckInterval, until ctx is done.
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
		dc.updateTick()
	}
}

// updateTick tries the stored updates again, so the ones of a sibling
// left untried while it was to confirm open once it is valid, then
// sends the open identity's state to the siblings if it changed, or
// again, unchanged, once half of UpdateExpiry passed since the last
// emission.
func (dc *Channel) updateTick() {
	dc.tryUpdates()
	dc.checkUpdate()
	dc.checkSelfConfirmed()
	dc.checkConfirmHints()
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
	dc.checkCard()
}

// checkCard emits this device's sibling card for the open identity while
// the device is still to confirm in it: when the card changed, or once
// half of UpdateExpiry passed since it was last emitted. The caller holds
// updMu.
func (dc *Channel) checkCard() {
	var exp time.Duration
	if dc.UpdateExpiry != nil {
		exp = dc.UpdateExpiry()
	}
	if !dc.Session.SiblingCardDue(exp) {
		return
	}
	emitted, err := dc.Session.EmitSiblingCard(dc.KsPath, dc.envelopes())
	if err != nil {
		client.Dbg("device channel: sibling card: %v", err)
		return
	}
	if !emitted {
		return
	}
	if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
		client.Dbg("device channel: sibling card: %v", err)
	}
	dc.scheduleEmpty()
	dc.Wake()
}

// envelopes returns the number of envelopes every update carries at
// least.
func (dc *Channel) envelopes() int {
	if dc.UpdateEnvelopes != nil {
		if n := dc.UpdateEnvelopes(); n >= 2 {
			return n
		}
		return 2
	}
	return keystore.DefaultEnvelopes
}

// checkEnvelopes runs OnEnvelopesShort when the open identity's
// recipients exceed the envelopes, once for each recipient count.
func (dc *Channel) checkEnvelopes(envelopes int) {
	n := len(dc.Session.Identity.UpdateRecipients())
	if n <= envelopes {
		dc.envelopesWarned.Store(0)
		return
	}
	if dc.envelopesWarned.Swap(int64(n)) != int64(n) && dc.OnEnvelopesShort != nil {
		dc.OnEnvelopesShort(n, envelopes)
	}
}

// emitUpdate sends state, whose hash is h, to the siblings as an
// identity update and records h on the identity.
func (dc *Channel) emitUpdate(state, h []byte) {
	envelopes := dc.envelopes()
	dc.checkEnvelopes(envelopes)
	emitted, err := dc.Session.EmitUpdate(dc.KsPath, state, envelopes)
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
	dc.scheduleEmpty()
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
	// Cards first: trying the updates marks a blob and may drop it.
	cards, err := dc.Session.TrySiblingCards(dc.KsPath)
	if err != nil {
		client.Dbg("device channel: sibling cards: %v", err)
	}
	if cards && dc.OnOwnGraphChanged != nil {
		dc.OnOwnGraphChanged()
	}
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
		if cards {
			dc.endorseCodeConfirmed()
		}
		return
	}
	_, before, ok := dc.stateHash()
	inSync := ok && bytes.Equal(before, dc.Session.Identity.UpdateHashValue())
	dc.ApplyUpdates(ups)
	dc.endorseCodeConfirmed()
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

// endorseCodeConfirmed confirms in the open identity the siblings
// confirmed with their code whose card may just have arrived.
func (dc *Channel) endorseCodeConfirmed() {
	if changed, err := dc.Session.EndorseCodeConfirmed(dc.KsPath); err != nil {
		client.Dbg("device channel: confirmations: %v", err)
	} else if changed && dc.OnOwnGraphChanged != nil {
		dc.OnOwnGraphChanged()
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
			client.Dbg("device channel: identity update to %x: %v", s.DeviceID, err)
			return
		}
		var m deviceMsg
		if json.Unmarshal(reply, &m) != nil || m.Type != msgUpdateAck || m.Ack == nil {
			client.Dbg("device channel: identity update to %x: not acknowledged", s.DeviceID)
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

// scheduleEmpty stores the instant of the next empty update, emptyWait
// from now, and wakes runEmpty.
func (dc *Channel) scheduleEmpty() time.Time {
	at := time.Now().Add(emptyWait())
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
			fallback = keystore.SealedUpdateSize(len(state), dc.envelopes())
		}
		emitted, err := dc.Session.EmitEmptyUpdate(dc.KsPath, fallback, dc.envelopes())
		if err != nil {
			client.Dbg("device channel: empty update: %v", err)
		}
		if emitted {
			dc.Wake()
		}
		dc.scheduleEmpty()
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
