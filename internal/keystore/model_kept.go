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
	"slices"
	"strconv"
	"time"

	"neutrino/internal/keymodel"
)

// keptItem identifies a removal request for ModelKept: its item and the
// time it was issued, so a newer request of the same signer is new.
func keptItem(r keymodel.RemovalRequest) string {
	return keymodel.RemovalItem(r).String() + ":" + strconv.FormatInt(r.Issued, 10)
}

// othersRequestsLocked returns the removal requests on target signed by
// active devices other than target, and whether this device signed one.
func (ks *Keystore) othersRequestsLocked(me, target keymodel.KeyID, now int64) (others []keymodel.RemovalRequest, mine bool) {
	for _, r := range ks.ModelGraph.RemovalRequests(target) {
		switch {
		case r.Signer == me:
			mine = true
		case r.Signer != target && ks.ModelGraph.Active(r.Signer, now):
			others = append(others, r)
		}
	}
	return others, mine
}

// keptLocked reports whether this device answered "in use" for target
// against every removal request other devices hold on it, and holds
// none itself.
func (ks *Keystore) keptLocked(me, target keymodel.KeyID, now int64) bool {
	others, mine := ks.othersRequestsLocked(me, target, now)
	if mine || len(others) == 0 {
		return false
	}
	kept := ks.ModelKept[target.String()]
	for _, r := range others {
		if !slices.Contains(kept, keptItem(r)) {
			return false
		}
	}
	return true
}

// KeepDevice records the answer "in use", given with target's code, to
// the removal requests other devices hold on it: this device sends it
// the identity's updates again, until a new request arrives. It holds
// only on this device.
func (ks *Keystore) KeepDevice(target keymodel.KeyID) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	others, mine := ks.othersRequestsLocked(me.ID(), target, time.Now().UTC().Unix())
	if mine {
		return ErrRemovalTarget
	}
	items := make([]string, 0, len(others))
	for _, r := range others {
		items = append(items, keptItem(r))
	}
	if ks.ModelKept == nil {
		ks.ModelKept = map[string][]string{}
	}
	ks.ModelKept[target.String()] = items
	return nil
}

// HasOwnRemoval reports whether this device asked to remove target.
func (ks *Keystore) HasOwnRemoval(target keymodel.KeyID) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil || ks.ModelGraph == nil {
		return false
	}
	_, mine := ks.othersRequestsLocked(me.ID(), target, time.Now().UTC().Unix())
	return mine
}

// WithdrawRemoval withdraws this device's removal request on target,
// answered "in use" with target's code.
func (ks *Keystore) WithdrawRemoval(target keymodel.KeyID) error {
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
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	for _, r := range g.RemovalRequests(target) {
		if r.Signer != me.ID() {
			continue
		}
		issued := max(time.Now().UTC().Unix(), r.Issued+1)
		if err := g.AddWithdrawal(keymodel.NewWithdrawal(root.ID(), target, me, issued)); err != nil && err != keymodel.ErrDuplicate {
			return err
		}
	}
	ks.ModelGraph = g
	return nil
}
