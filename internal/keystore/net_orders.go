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
	"fmt"
	"time"

	"neutrino/internal/i18n"
)

// A remote nuke and an ordered detach act only with the network-key
// signatures of as many members, other than the target, as the network
// threshold asks: the member that asks signs first, the others confirm
// the same order once the user typed on them the code shown on the
// asking member, and each signature is checked against the signer's
// network key, active in the network.

// proofSigners counts the distinct active members, other than the
// target, whose signature on p verifies: its emitter and its cosigners.
func (d DeviceSection) proofSigners(p NetProof) int {
	now := time.Now()
	g := d.network(now)
	msg := netProofMsg(p)
	seen := map[string]bool{}
	for _, c := range append([]NetCosign{{EmitterID: p.EmitterID, Sig: p.Sig}}, p.Cosigns...) {
		if bytes.Equal(c.EmitterID, p.TargetID) || seen[string(c.EmitterID)] {
			continue
		}
		if pub, ok := d.activeNetKey(g, c.EmitterID, now); ok && pub.Verify(msg, c.Sig) {
			seen[string(c.EmitterID)] = true
		}
	}
	return len(seen)
}

// proofComplete reports whether p's signers reach the network threshold.
func (d DeviceSection) proofComplete(p NetProof) bool {
	return d.proofSigners(p) >= d.network(time.Now()).Threshold()
}

// netThreshold returns the network threshold in force.
func (d DeviceSection) netThreshold() int {
	return d.network(time.Now()).Threshold()
}

// mergeCosigns adds to dst the cosigns of src it lacks, for the same
// order. Reports whether dst changed.
func mergeCosigns(dst *NetProof, src NetProof) bool {
	if dst.Kind != src.Kind || !bytes.Equal(dst.EmitterID, src.EmitterID) || !bytes.Equal(dst.TargetID, src.TargetID) || !dst.Ts.Equal(src.Ts) {
		return false
	}
	changed := false
	for _, c := range src.Cosigns {
		known := bytes.Equal(c.EmitterID, dst.EmitterID)
		for _, x := range dst.Cosigns {
			if bytes.Equal(x.EmitterID, c.EmitterID) {
				known = true
				break
			}
		}
		if !known {
			dst.Cosigns = append(dst.Cosigns, c)
			changed = true
		}
	}
	return changed
}

// hasSigned reports whether device id signed p.
func hasSigned(p NetProof, id []byte) bool {
	if bytes.Equal(p.EmitterID, id) {
		return true
	}
	for _, c := range p.Cosigns {
		if bytes.Equal(c.EmitterID, id) {
			return true
		}
	}
	return false
}

// NetOrder is an order of another member waiting for this device's
// confirmation: a remote nuke or a detach of TargetID, asked by
// RequesterID, with Signers of Threshold signatures.
type NetOrder struct {
	Kind        string
	RequesterID []byte
	TargetID    []byte
	Signers     int
	Threshold   int
}

// PendingNetOrders returns the remote nukes and detaches asked by
// another member, not on this device, that this device has not
// confirmed yet and that still lack signatures.
func (u *UnlockedSlot) PendingNetOrders() []NetOrder {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	var out []NetOrder
	add := func(p NetProof) {
		if bytes.Equal(p.TargetID, d.DeviceID) || hasSigned(p, d.DeviceID) || !d.validProof(p) || d.proofComplete(p) {
			return
		}
		out = append(out, NetOrder{Kind: p.Kind, RequesterID: append([]byte(nil), p.EmitterID...), TargetID: append([]byte(nil), p.TargetID...),
			Signers: d.proofSigners(p), Threshold: d.netThreshold()})
	}
	for _, a := range d.Alerts {
		for _, n := range a.Notices {
			if n.Origin == AlertOriginRemoteNuke && n.Proof != nil {
				add(*n.Proof)
			}
		}
	}
	for _, p := range d.DetachOrders {
		add(p)
	}
	return out
}

// findOrder returns the order of kind asked by requesterID on targetID,
// as held here, or nil.
func (d *DeviceSection) findOrder(kind string, requesterID, targetID []byte) *NetProof {
	switch kind {
	case NetActionRemoteNuke:
		i, ok := d.alertIndex(targetID)
		if !ok {
			return nil
		}
		for j := range d.Alerts[i].Notices {
			if n := &d.Alerts[i].Notices[j]; n.Origin == AlertOriginRemoteNuke && n.Proof != nil && bytes.Equal(n.Proof.EmitterID, requesterID) {
				return n.Proof
			}
		}
	case NetActionDetach:
		for i := range d.DetachOrders {
			if p := &d.DetachOrders[i]; bytes.Equal(p.TargetID, targetID) && bytes.Equal(p.EmitterID, requesterID) {
				return p
			}
		}
	}
	return nil
}

// CosignNetOrder confirms, with this device's network key opened with
// password, the order of kind asked by requesterID on targetID: a remote
// nuke queues its command for the target once the order holds and marks
// the target seized from the time the issuer declared, confirmed, so
// every identity asks its removal at its opening (ApplySelfAlerts); a
// detach removes the target. The order goes to every sibling again either way. complete
// reports whether the order now holds.
func (u *UnlockedSlot) CosignNetOrder(path, password, kind string, requesterID, targetID []byte) (complete bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		p := d.findOrder(kind, requesterID, targetID)
		if p == nil || bytes.Equal(targetID, d.DeviceID) || !d.validProof(*p) {
			return false, errors.New(i18n.T("keystore.err_order_unknown"))
		}
		if !hasSigned(*p, d.DeviceID) {
			p.Cosigns = append(p.Cosigns, NetCosign{EmitterID: append([]byte(nil), d.DeviceID...), Sig: signer.Sign(netProofMsg(*p))})
		}
		complete = d.proofComplete(*p)
		switch kind {
		case NetActionRemoteNuke:
			if complete {
				d.queueNuke(*p)
			}
			d.queueOutAll(DeliveryAlert, targetID, nil, nil)
			d.markSeized(targetID, p.Since, true)
		case NetActionDetach:
			if complete {
				order := *p
				d.dropDetachOrder(targetID)
				d.applyDetach(targetID, &order)
			}
			d.queueOutAll(DeliveryExit, targetID, nil, nil)
		}
		return true, nil
	})
	return complete, err
}

// keepDetachOrder adds p to DetachOrders, or merges its cosigns into
// the order already held from the same requester on the same target. Reports whether anything
// changed, and the order as held.
func (d *DeviceSection) keepDetachOrder(p NetProof) (NetProof, bool) {
	for i := range d.DetachOrders {
		if bytes.Equal(d.DetachOrders[i].TargetID, p.TargetID) && bytes.Equal(d.DetachOrders[i].EmitterID, p.EmitterID) {
			if mergeCosigns(&d.DetachOrders[i], p) {
				return d.DetachOrders[i], true
			}
			return d.DetachOrders[i], false
		}
	}
	d.DetachOrders = append(d.DetachOrders, p)
	return p, true
}

// dropDetachOrder forgets the detach order on targetID.
func (d *DeviceSection) dropDetachOrder(targetID []byte) {
	out := d.DetachOrders[:0]
	for _, p := range d.DetachOrders {
		if !bytes.Equal(p.TargetID, targetID) {
			out = append(out, p)
		}
	}
	d.DetachOrders = out
}

// ErrOrderThreshold is returned for a remote nuke or a detach the
// network can never confirm: its active members other than the target
// are fewer than the network threshold.
var ErrOrderThreshold = errors.New("order below the network threshold")

// orderReachable returns an error wrapping ErrOrderThreshold when the
// active members other than targetID cannot reach the network threshold.
func (d DeviceSection) orderReachable(targetID []byte) error {
	now := time.Now()
	g := d.network(now)
	others := 0
	if _, ok := d.activeNetKey(g, d.DeviceID, now); ok {
		others++
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, targetID) {
			continue
		}
		if _, ok := d.activeNetKey(g, s.DeviceID, now); ok {
			others++
		}
	}
	if others < g.Threshold() {
		return fmt.Errorf("%w: %s", ErrOrderThreshold, i18n.T("keystore.err_order_threshold", others, g.Threshold()))
	}
	return nil
}

// NetOrderSigners returns how many signatures this device counts on the
// order of kind asked by requesterID on targetID, and the network
// threshold.
func (u *UnlockedSlot) NetOrderSigners(kind string, requesterID, targetID []byte) (signers, threshold int) {
	d, ok := u.Devices()
	if !ok {
		return 0, 0
	}
	if p := d.findOrder(kind, requesterID, targetID); p != nil {
		signers = d.proofSigners(*p)
	}
	return signers, d.netThreshold()
}
