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
	"time"

	"neutrino/internal/keymodel"
)

// SelfRemovalAsk is a removal of this device that other devices asked
// and this one has not answered yet.
type SelfRemovalAsk struct {
	Requesters []OwnDevice
	// Kind is the kind of the latest request.
	Kind keymodel.RemovalKind
}

// selfRemovalLocked returns the removal requests on this device newer
// than its latest refusal and not answered yet.
func (ks *Keystore) selfRemovalLocked() (keymodel.KeyID, []keymodel.RemovalRequest) {
	g := ks.ModelGraph
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if g == nil || err != nil {
		return keymodel.KeyID{}, nil
	}
	ref, _ := g.Refusal(me.ID())
	dec := ks.decisionsLocked()
	var out []keymodel.RemovalRequest
	for _, r := range g.RemovalRequests(me.ID()) {
		if r.Issued > ref.Issued && dec.IsNew(keymodel.RemovalItem(r)) {
			out = append(out, r)
		}
	}
	return me.ID(), out
}

// SelfRemoval returns the removal of this device to answer, if any.
func (ks *Keystore) SelfRemoval() (SelfRemovalAsk, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	_, reqs := ks.selfRemovalLocked()
	if len(reqs) == 0 {
		return SelfRemovalAsk{}, false
	}
	now := time.Now().UTC().Unix()
	var ask SelfRemovalAsk
	var latest int64
	for _, r := range reqs {
		ask.Requesters = append(ask.Requesters, ks.ownDeviceLocked(r.Signer, now))
		if r.Issued >= latest {
			latest, ask.Kind = r.Issued, r.Kind
		}
	}
	return ask, true
}

// AnswerSelfRemoval answers the removal of this device: refuse signs a
// refusal that reaches the other devices with the graph's news; either
// way the requests are answered. The requests stay: a refusal never
// cancels a removal.
func (ks *Keystore) AnswerSelfRemoval(refuse bool) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	_, reqs := ks.selfRemovalLocked()
	if len(reqs) == 0 {
		return nil
	}
	if refuse {
		root, err := ks.modelRootLocked()
		if err != nil {
			return err
		}
		k, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
		if err != nil {
			return ErrNoModelDevice
		}
		g := ks.ModelGraph.Clone()
		if g == nil {
			return ErrNoModelDevice
		}
		issued := time.Now().UTC().Unix()
		for _, r := range reqs {
			if r.Issued >= issued {
				issued = r.Issued + 1
			}
		}
		if err := g.AddRefusal(keymodel.NewRefusal(root.ID(), k, issued)); err != nil {
			return err
		}
		ks.ModelGraph = g
	}
	for _, r := range reqs {
		ks.decideLocked(keymodel.RemovalItem(r))
	}
	return nil
}

// RefusalAlert is a device of the own graph that refused its removal:
// either it or a device that asked is in someone else's hands.
type RefusalAlert struct {
	Device     OwnDevice
	Requesters []OwnDevice
	item       keymodel.KeyID
}

// RefusalAlerts returns the refusals this device has not answered yet,
// of devices with removal requests older than the refusal.
func (ks *Keystore) RefusalAlerts() []RefusalAlert {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if g == nil || err != nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	dec := ks.decisionsLocked()
	var out []RefusalAlert
	for _, id := range g.Devices() {
		if id == me.ID() {
			continue
		}
		ref, ok := g.Refusal(id)
		if !ok || !dec.IsNew(keymodel.RefusalItem(ref)) {
			continue
		}
		if st, _ := g.State(id, now); st == keymodel.Revoked {
			continue
		}
		a := RefusalAlert{Device: ks.ownDeviceLocked(id, now), item: keymodel.RefusalItem(ref)}
		for _, r := range g.RemovalRequests(id) {
			if r.Issued <= ref.Issued {
				a.Requesters = append(a.Requesters, ks.ownDeviceLocked(r.Signer, now))
			}
		}
		if len(a.Requesters) > 0 {
			out = append(out, a)
		}
	}
	return out
}

// AnswerRefusal answers a refusal: withMe, after the code shown on the
// device that refused was checked, withdraws this device's own request
// to remove it, if any; otherwise the caller goes on with the procedure
// for a lost or seized device.
func (ks *Keystore) AnswerRefusal(a RefusalAlert, withMe bool) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if withMe {
		root, err := ks.modelRootLocked()
		if err != nil {
			return err
		}
		k, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
		if err != nil || ks.ModelGraph == nil {
			return ErrNoModelDevice
		}
		for _, r := range ks.ModelGraph.RemovalRequests(a.Device.ID) {
			if r.Signer != k.ID() {
				continue
			}
			g := ks.ModelGraph.Clone()
			if g == nil {
				return ErrNoModelDevice
			}
			issued := max(time.Now().UTC().Unix(), r.Issued+1)
			if err := g.AddWithdrawal(keymodel.NewWithdrawal(root.ID(), a.Device.ID, k, issued)); err != nil && err != keymodel.ErrDuplicate {
				return err
			}
			ks.ModelGraph = g
		}
	}
	ks.decideLocked(a.item)
	return nil
}
