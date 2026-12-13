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

// ForwardedKind is the kind of an item of the own identity a contact
// forwarded.
type ForwardedKind int

const (
	// ForwardedDevice: a device of the identity still to confirm.
	ForwardedDevice ForwardedKind = iota
	// ForwardedRemoval: a removal another device asked.
	ForwardedRemoval
)

// Forwarded is an item of the own identity a contact forwarded, new
// for this device and not decided by it yet.
type Forwarded struct {
	Kind ForwardedKind
	// Device is the device to confirm, or the target of the removal.
	Device OwnDevice
	// Requester is the device that asked the removal.
	Requester OwnDevice
}

// applyForwardLocked adds to the own graph what a contact forwarded of
// this identity: the certificates, the renewals, the news; each item is checked against the own graph. The
// items new for this device that it has not decided yet are passed to
// OnForwarded. Reports whether the own graph changed.
func (ks *Keystore) applyForwardLocked(f keymodel.Forward, now int64) bool {
	if ks.ModelGraph == nil {
		return false
	}
	root, err := ks.rootPubLocked()
	if err != nil {
		return false
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return false
	}
	known := map[keymodel.KeyID]bool{}
	for _, id := range g.Devices() {
		known[id] = true
	}
	askedBefore := map[keymodel.KeyID]bool{}
	for _, id := range g.Devices() {
		for _, r := range g.RemovalRequests(id) {
			askedBefore[keymodel.RemovalItem(r)] = true
		}
	}
	var certs []keymodel.DeviceCert
	for _, c := range f.Certs {
		if c.Root == root.ID() {
			certs = append(certs, c)
		}
	}
	changed := mergeCerts(g, certs, now)
	for _, r := range f.Renewals {
		if r.Root != root.ID() {
			continue
		}
		before, _ := g.LastRenewal(r.Device)
		if g.AddRenewal(r, now) == nil {
			if after, _ := g.LastRenewal(r.Device); after.Written != before.Written {
				changed = true
			}
		}
	}
	if g.ApplyNews(f.News) {
		changed = true
	}
	if !changed {
		return false
	}
	ks.ModelGraph = g
	decided := ks.decisionsLocked()
	me, _ := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	var out []Forwarded
	for _, id := range g.Devices() {
		if st, _ := g.State(id, now); st == keymodel.ToConfirm && !known[id] && decided.IsNew(id) && !ks.ModelRestoreAsk {
			out = append(out, Forwarded{Kind: ForwardedDevice, Device: ks.ownDeviceLocked(id, now)})
		}
		for _, r := range g.RemovalRequests(id) {
			item := keymodel.RemovalItem(r)
			if askedBefore[item] || !decided.IsNew(item) || (me != nil && r.Signer == me.ID()) {
				continue
			}
			out = append(out, Forwarded{Kind: ForwardedRemoval, Device: ks.ownDeviceLocked(id, now), Requester: ks.ownDeviceLocked(r.Signer, now)})
		}
	}
	if len(out) > 0 && ks.OnForwarded != nil {
		cb := ks.OnForwarded
		go cb(out)
	}
	return true
}

// decisionsLocked returns the items this device decided.
func (ks *Keystore) decisionsLocked() keymodel.Decisions {
	d := keymodel.Decisions{}
	for _, id := range ks.ModelDecided {
		d.Decide(id)
	}
	return d
}

// decideLocked records that this device decided item.
func (ks *Keystore) decideLocked(item keymodel.KeyID) {
	for _, id := range ks.ModelDecided {
		if id == item {
			return
		}
	}
	ks.ModelDecided = append(ks.ModelDecided, item)
}

// ownDeviceLocked describes device id of the own graph.
func (ks *Keystore) ownDeviceLocked(id keymodel.KeyID, now int64) OwnDevice {
	g := ks.ModelGraph
	p, _ := g.Device(id)
	st, _ := g.State(id, now)
	d := OwnDevice{ID: id, Fingerprint: keymodel.Fingerprint(p), State: st, Removal: g.RemovalCount(id, now), Threshold: g.Threshold()}
	if st == keymodel.ToConfirm {
		d.ConfirmedBy, d.ConfirmRequired, d.ConfirmMissing = g.Confirmations(id, now)
	}
	if t, ok := ks.ModelEntered[id.String()]; ok {
		d.Entered = time.Unix(t, 0)
	}
	for _, r := range g.RemovalRequests(id) {
		if r.Kind == keymodel.Dismissed {
			d.Dismissed = true
		}
	}
	if e, ok := g.Expiry(id); ok && e > 0 {
		d.Expiry = time.Unix(e, 0)
	}
	if r, ok := g.LastRenewal(id); ok && r.Written > 0 {
		d.LastSign = time.Unix(r.Written, 0)
	} else if c, ok := g.Cert(id); ok && c.Issued > 0 {
		d.LastSign = time.Unix(c.Issued, 0)
	}
	for _, rec := range ks.KnownDevices {
		if rec.ModelDevice != nil && rec.ModelDevice.ID() == id {
			d.Label = rec.Label
			d.Sibling = append([]byte(nil), rec.DeviceID...)
			break
		}
	}
	return d
}
