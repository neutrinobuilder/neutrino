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
	"errors"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// noteEnteredLocked records the time now for every device of the own
// graph not yet in ModelEntered.
func (ks *Keystore) noteEnteredLocked(now time.Time) {
	if ks.ModelGraph == nil {
		return
	}
	for _, id := range ks.ModelGraph.Devices() {
		k := id.String()
		if _, ok := ks.ModelEntered[k]; ok {
			continue
		}
		if ks.ModelEntered == nil {
			ks.ModelEntered = map[string]int64{}
		}
		ks.ModelEntered[k] = now.UTC().Unix()
	}
}

// OwnDevice is a device of the own graph as /dev-remove shows it.
type OwnDevice struct {
	ID          keymodel.KeyID
	Label       string
	Fingerprint string
	State       keymodel.State
	// Entered is when this device first saw it, zero if never.
	Entered time.Time
	// Removal counts the devices that asked to remove it, over the
	// threshold that removes it.
	Removal, Threshold int
	// Sibling is its DeviceID in the sibling network, nil when this
	// device does not know it as a sibling.
	Sibling []byte
	// For a device to confirm (keymodel.Graph.Confirmations): the
	// devices whose confirmation counts, how many it needs, and the
	// valid devices that have not confirmed it yet.
	ConfirmedBy, ConfirmMissing []keymodel.KeyID
	ConfirmRequired             int
	// BackupOrigin marks, in the questions after a restore with the file,
	// the device the backup came from (RestoreAskDevices).
	BackupOrigin bool
	// Dismissed: a removal request marks it no longer in use or broken.
	Dismissed bool
	// Expiry is when it stops being valid unless renewed, zero if
	// unknown.
	Expiry time.Time
	// LastSign is its latest known sign of life: its latest renewal,
	// signed by the device itself, or the time of its certificate when it
	// never renewed; zero if unknown. A sibling's heartbeat raises it
	// (devicenet.RaiseLastSign).
	LastSign time.Time
}

// OwnDevices returns the devices of the own graph other than this one,
// in topological order, with the name this device knows them by.
func (ks *Keystore) OwnDevices() []OwnDevice {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	var out []OwnDevice
	for _, id := range ks.ModelGraph.Devices() {
		if id != me.ID() {
			out = append(out, ks.ownDeviceLocked(id, now))
		}
	}
	return out
}

// RemoveDestroyedSibling asks, with this device's key for the
// identity, to remove from the own graph the device that sibling, a
// device of the sibling network destroyed (its own self-alert, or its
// decoy identity seen running by this device, or its remote nuke
// confirmed by the user), has for the identity, as kind from since.
// changed is false when the
// identity does not know that sibling's device, holds it revoked, or
// this device already asked.
func (ks *Keystore) RemoveDestroyedSibling(sibling []byte, kind keymodel.RemovalKind, since time.Time) (changed bool, err error) {
	ks.mu.Lock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		ks.mu.Unlock()
		return false, nil
	}
	var target keymodel.KeyID
	found := false
	for _, rec := range ks.KnownDevices {
		if rec.ModelDevice != nil && bytes.Equal(rec.DeviceID, sibling) {
			target, found = rec.ModelDevice.ID(), true
			break
		}
	}
	if !found || target == me.ID() {
		ks.mu.Unlock()
		return false, nil
	}
	if st, ok := ks.ModelGraph.State(target, time.Now().UTC().Unix()); !ok || st == keymodel.Revoked {
		ks.mu.Unlock()
		return false, nil
	}
	for _, r := range ks.ModelGraph.RemovalRequests(target) {
		if r.Signer == me.ID() {
			ks.mu.Unlock()
			return false, nil
		}
	}
	ks.mu.Unlock()
	if err := ks.RequestRemoval(target, kind, since); err != nil {
		return false, err
	}
	return true, nil
}

// ErrRemovalTarget is returned for a removal of this device itself or of
// a device the own graph does not know or already holds revoked.
var ErrRemovalTarget = errors.New(i18n.T("keystore.err_removal_target"))

// RequestRemoval asks, with this device's key for the identity, to
// remove target from the own graph: kind Dismissed for a device no
// longer in use or broken but in the user's hands, Seized for one lost
// or seized, which also declares since, the time it left the user's
// hands, and the devices it brought in before that time
// (Graph.LegitBefore). The request counts with the threshold's other
// requests; the target stops receiving the identity at once.
func (ks *Keystore) RequestRemoval(target keymodel.KeyID, kind keymodel.RemovalKind, since time.Time) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	root, err := ks.rootPubLocked()
	if err != nil {
		return err
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	now := time.Now().UTC()
	if st, ok := ks.ModelGraph.State(target, now.Unix()); !ok || st == keymodel.Revoked || target == me.ID() {
		return ErrRemovalTarget
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	if err := g.AddRemoval(keymodel.NewRemovalRequest(root.ID(), target, kind, me, now.Unix())); err != nil {
		return err
	}
	if kind == keymodel.Seized {
		// A device merged since the last save enters now.
		ks.noteEnteredLocked(now)
		legit := g.LegitBefore(target, since.UTC().Unix(), ks.enteredLocked())
		if err := g.AddDeclaration(keymodel.NewDeclaration(root.ID(), target, since.UTC().Unix(), legit, me)); err != nil && err != keymodel.ErrDuplicate {
			return err
		}
	}
	ks.ModelGraph = g
	for _, r := range g.RemovalRequests(target) {
		ks.decideLocked(keymodel.RemovalItem(r))
	}
	return nil
}

// RemovalPreview returns the devices target brought in that this device
// saw enter at since or later: a seizure declared from since makes them
// to confirm again, unless other devices vouch for them.
func (ks *Keystore) RemovalPreview(target keymodel.KeyID, since time.Time) []OwnDevice {
	ks.mu.Lock()
	g := ks.ModelGraph
	ks.noteEnteredLocked(time.Now())
	entered := ks.enteredLocked()
	ks.mu.Unlock()
	if g == nil {
		return nil
	}
	legit := map[keymodel.KeyID]bool{}
	for _, id := range g.LegitBefore(target, since.UTC().Unix(), entered) {
		legit[id] = true
	}
	var out []OwnDevice
	for _, d := range ks.OwnDevices() {
		for _, id := range g.EndorsedBy(target) {
			if id == d.ID && !legit[id] {
				out = append(out, d)
			}
		}
	}
	return out
}

func (ks *Keystore) enteredLocked() map[keymodel.KeyID]int64 {
	out := map[keymodel.KeyID]int64{}
	if ks.ModelGraph == nil {
		return out
	}
	for _, id := range ks.ModelGraph.Devices() {
		if t, ok := ks.ModelEntered[id.String()]; ok {
			out[id] = t
		}
	}
	return out
}

// OwnNews returns the signed items of the own graph, nil if none.
func (ks *Keystore) OwnNews() *keymodel.News {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return nil
	}
	n := ks.ModelGraph.News()
	if n.Empty() {
		return nil
	}
	return &n
}

// RemovalAsk is a removal another device of the identity asked and this
// device has not confirmed yet: Requester asked to remove Target, as
// Kind, and for a seizure declared Since.
type RemovalAsk struct {
	Target    OwnDevice
	Requester OwnDevice
	// RequesterSibling is the requester's DeviceID in the sibling
	// network, where its code is asked; nil when this device does not
	// know it as a sibling.
	RequesterSibling []byte
	Kind             keymodel.RemovalKind
	Since            time.Time
}

// PendingRemovals returns the removals asked by another active device of
// the identity on a device other than this one, not revoked yet, that
// this device has not asked itself.
func (ks *Keystore) PendingRemovals() []RemovalAsk {
	devices := ks.OwnDevices()
	byID := map[keymodel.KeyID]OwnDevice{}
	for _, d := range devices {
		byID[d.ID] = d
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return nil
	}
	g := ks.ModelGraph
	now := time.Now().UTC().Unix()
	var out []RemovalAsk
	for _, target := range devices {
		if target.State == keymodel.Revoked {
			continue
		}
		reqs := g.RemovalRequests(target.ID)
		mine := false
		for _, r := range reqs {
			if r.Signer == me.ID() {
				mine = true
			}
		}
		if mine || ks.keptLocked(me.ID(), target.ID, now) {
			continue
		}
		for _, r := range reqs {
			requester, ok := byID[r.Signer]
			if !ok || r.Signer == target.ID || !g.Active(r.Signer, now) {
				continue
			}
			ask := RemovalAsk{Target: target, Requester: requester, Kind: r.Kind}
			for _, d := range g.Declarations(target.ID) {
				if d.Signer == r.Signer {
					ask.Since = time.Unix(d.Since, 0)
				}
			}
			for _, rec := range ks.KnownDevices {
				if rec.ModelDevice != nil && rec.ModelDevice.ID() == r.Signer {
					ask.RequesterSibling = append([]byte(nil), rec.DeviceID...)
				}
			}
			out = append(out, ask)
		}
	}
	return out
}

// CosignRemoval confirms the removal ask: this device asks to remove the
// same target as the same kind and, for a seizure, declares the same
// time, with the devices it saw enter before it as legitimate.
func (ks *Keystore) CosignRemoval(ask RemovalAsk) error {
	return ks.RequestRemoval(ask.Target.ID, ask.Kind, ask.Since)
}

// OwnSummary is what the own graph says of the identity's devices as a
// whole.
type OwnSummary struct {
	// Valid is how many devices are valid, this one included.
	Valid int
	// Threshold is the graph's threshold S.
	Threshold int
	// Mine is this device's own state.
	Mine keymodel.State
	// Label is this device's name, "" if none was chosen.
	Label string
	// ID is this device's key for the identity, zero when it has none.
	ID keymodel.KeyID
	// Fingerprint is this device's fingerprint for the identity, the
	// one a contact compares out of band; "" when it has no key.
	Fingerprint string
}

// OwnSummaryNow returns the summary of the own graph.
func (ks *Keystore) OwnSummaryNow() OwnSummary {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return OwnSummary{Valid: 1, Threshold: 2, Mine: keymodel.Valid, Label: ks.DeviceLabel}
	}
	now := time.Now().UTC().Unix()
	out := OwnSummary{Threshold: ks.ModelGraph.Threshold(), Mine: keymodel.Valid, Label: ks.DeviceLabel}
	me, _ := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if me != nil {
		out.ID = me.ID()
		out.Fingerprint = keymodel.Fingerprint(me.Public())
	}
	for id, st := range ks.ModelGraph.States(now) {
		if st == keymodel.Valid || st == keymodel.Contested {
			out.Valid++
		}
		if me != nil && id == me.ID() {
			out.Mine = st
		}
	}
	return out
}

// RemovalOutlook is how far the removal of a device can go with the
// devices of the identity at hand.
type RemovalOutlook struct {
	// Possible is how many valid devices other than the target, this one
	// included, can confirm the removal.
	Possible int
	// Threshold is the graph's threshold S.
	Threshold int
	// Expiry is when the target stops being valid at the contacts unless
	// it renews.
	Expiry time.Time
}

// RemovalOutlookFor returns the outlook of the removal of target.
func (ks *Keystore) RemovalOutlookFor(target keymodel.KeyID) RemovalOutlook {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return RemovalOutlook{Threshold: 2}
	}
	now := time.Now().UTC().Unix()
	out := RemovalOutlook{Threshold: ks.ModelGraph.Threshold()}
	for id, st := range ks.ModelGraph.States(now) {
		if id != target && (st == keymodel.Valid || st == keymodel.Contested) {
			out.Possible++
		}
	}
	if e, ok := ks.ModelGraph.Expiry(target); ok && e > 0 {
		out.Expiry = time.Unix(e, 0)
	}
	return out
}

// ThresholdProposal returns the lower threshold Neutrino proposes after a
// device no longer in use or broken was removed and the valid devices
// fell below 2S-1: the value for the devices still known. ok is false
// when there is nothing to propose, a change is already collecting
// confirmations, or the removal was of a device lost or seized.
func (ks *Keystore) ThresholdProposal() (newThreshold int, ok bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	if g == nil {
		return 0, false
	}
	if _, pending := g.PendingThreshold(); pending {
		return 0, false
	}
	now := time.Now().UTC().Unix()
	target := keymodel.Threshold(g.Known(now))
	if target >= g.Threshold() {
		return 0, false
	}
	dismissed := false
	for id, st := range g.States(now) {
		if st != keymodel.Revoked {
			continue
		}
		if !g.DismissedOnly(id) {
			return 0, false
		}
		dismissed = true
	}
	return target, dismissed
}

// ProposeThreshold lowers the identity's threshold to newThreshold,
// signed by the root and confirmed by this device; the other devices
// confirm it with the code of this one (/dev-cosign) and the
// change applies with S of them.
func (ks *Keystore) ProposeThreshold(newThreshold int) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	root, err := ks.openRootLocked("threshold change")
	if err != nil {
		return err
	}
	c := keymodel.NewThresholdChange(root, newThreshold, g.ThresholdSeq()+1)
	c.EndorseBy(me)
	if !g.AddThresholdChange(c, time.Now().UTC().Unix()) {
		return keymodel.ErrBadThreshold
	}
	ks.ModelGraph = g
	return nil
}

// ThresholdToConfirm returns the change of the threshold another device
// of the identity proposed and this one has not confirmed yet, with the
// device that proposed it.
func (ks *Keystore) ThresholdToConfirm() (keymodel.ThresholdChange, OwnDevice, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return keymodel.ThresholdChange{}, OwnDevice{}, false
	}
	t, ok := ks.ModelGraph.PendingThreshold()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if !ok || err != nil || len(t.Endorsements) == 0 {
		return keymodel.ThresholdChange{}, OwnDevice{}, false
	}
	for _, e := range t.Endorsements {
		if e.Signer == me.ID() {
			return keymodel.ThresholdChange{}, OwnDevice{}, false
		}
	}
	return t, ks.ownDeviceLocked(t.Endorsements[0].Signer, time.Now().UTC().Unix()), true
}

// CosignThreshold confirms with this device the change of the threshold
// still collecting confirmations.
func (ks *Keystore) CosignThreshold() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	t, ok := ks.ModelGraph.PendingThreshold()
	if !ok {
		return keymodel.ErrBadThreshold
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	t.Endorsements = append([]keymodel.Endorsement(nil), t.Endorsements...)
	t.EndorseBy(me)
	if !g.AddThresholdChange(t, time.Now().UTC().Unix()) {
		return keymodel.ErrBadThreshold
	}
	ks.ModelGraph = g
	return nil
}

// RaiseThresholdIfDue raises the identity's threshold when the devices
// known call for a higher one: this device proposes the change, signed
// by the root, or confirms the one another device proposed for the same
// value; it applies with S confirmations of the threshold in force.
// Raising only narrows what a stolen device can do, so it needs no
// question. Reports whether the keystore changed.
func (ks *Keystore) RaiseThresholdIfDue() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	if g == nil {
		return false
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return false
	}
	now := time.Now().UTC().Unix()
	if !g.Active(me.ID(), now) {
		return false
	}
	target := keymodel.Threshold(g.Known(now))
	if target <= g.Threshold() {
		return false
	}
	ng := g.Clone()
	if ng == nil {
		return false
	}
	var c keymodel.ThresholdChange
	if t, ok := ng.PendingThreshold(); ok && t.NewThreshold == target {
		for _, e := range t.Endorsements {
			if e.Signer == me.ID() {
				return false
			}
		}
		c = t
		c.Endorsements = append([]keymodel.Endorsement(nil), t.Endorsements...)
	} else {
		root, err := ks.openRootLocked("threshold change")
		if err != nil {
			return false
		}
		c = keymodel.NewThresholdChange(root, target, ng.ThresholdSeq()+1)
	}
	c.EndorseBy(me)
	if !ng.AddThresholdChange(c, now) {
		return false
	}
	ks.ModelGraph = ng
	return true
}

// reconfirmDue reports whether id lost its endorsement by a seized
// device: it is confirmed again only one by one, with its code, never
// because it is a sibling of the network.
func reconfirmDue(g *keymodel.Graph, id keymodel.KeyID, now int64) bool {
	for _, r := range g.ToReconfirm(now) {
		if r.Device == id {
			return true
		}
	}
	return false
}

// ReconfirmAsk is a device of the own graph that entered after the
// declared time of a seizure, brought in by the seized device, and is to
// confirm again.
type ReconfirmAsk struct {
	Device OwnDevice
	By     OwnDevice
	Since  time.Time
}

// ReconfirmAsks returns the devices to confirm again that this device
// has not confirmed yet.
func (ks *Keystore) ReconfirmAsks() []ReconfirmAsk {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if g == nil || err != nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	var out []ReconfirmAsk
	for _, r := range g.ToReconfirm(now) {
		if r.Device == me.ID() {
			continue
		}
		mine := false
		if c, ok := g.Cert(r.Device); ok {
			for _, e := range c.Endorsements {
				if e.Signer == me.ID() {
					mine = true
				}
			}
		}
		if mine {
			continue
		}
		out = append(out, ReconfirmAsk{Device: ks.ownDeviceLocked(r.Device, now), By: ks.ownDeviceLocked(r.By, now), Since: time.Unix(r.Since, 0)})
	}
	return out
}

// ReconfirmDevice confirms again with this device a device that entered
// after the declared time of a seizure; the caller has checked the code
// shown on it.
func (ks *Keystore) ReconfirmDevice(id keymodel.KeyID) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	c, ok := g.Cert(id)
	if !ok {
		return ErrRemovalTarget
	}
	c.Endorse(me)
	if err := g.AddEndorsement(id, c.Endorsements[len(c.Endorsements)-1]); err != nil {
		return err
	}
	ks.ModelGraph = g
	ks.decideLocked(id)
	return nil
}
