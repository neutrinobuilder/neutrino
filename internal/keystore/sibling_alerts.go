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
	"encoding/json"
	"errors"
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// Origins of an alert notice.
const (
	// AlertOriginRemoteNuke: the issuer decided the remote nuke of the
	// target with its device network password.
	AlertOriginRemoteNuke = "remote_nuke"
	// AlertOriginSelf: the target announced its own trigger.
	AlertOriginSelf = "self"
	// AlertOriginDuress: the issuer found the target's decoy identity
	// running while its device channel stayed silent.
	AlertOriginDuress = "duress"
)

// Reasons of a self-destruction, carried in a self-alert.
const (
	SelfReasonCommand = "command"
	SelfReasonTime    = "time"
	SelfReasonUSB     = "usb"
	SelfReasonRemote  = "remote_nuke"
	SelfReasonDuress  = "duress"
)

// Kinds of a Delivery.
const (
	DeliveryExit      = "exit"
	DeliveryAlert     = "alert"
	DeliveryAlertDone = "alert_done"
)

// maxPendingExits bounds PendingExits; the oldest is dropped first.
const maxPendingExits = 64

// maxAlertNotices bounds the notices kept for one alert.
const maxAlertNotices = 8

// AlertNotice is one origin of an alert for TargetID, issued by
// IssuerID at Ts. A remote nuke carries Proof, the issuer's network-key
// signature; a self-alert or a duress alarm carries Sig and SigMLDSA,
// the issuer's device-key signatures of noticeMsg.
type AlertNotice struct {
	Origin   string    `json:"origin"`
	TargetID []byte    `json:"target_id"`
	IssuerID []byte    `json:"issuer_id"`
	Ts       time.Time `json:"ts"`
	Sig      []byte    `json:"sig,omitempty"`
	SigMLDSA []byte    `json:"sig_mldsa,omitempty"`
	Proof    *NetProof `json:"proof,omitempty"`
	// Reason, only in a self-alert, is the trigger that destroyed the
	// issuer (SelfReason*), covered by the signature.
	Reason string `json:"reason,omitempty"`
	// Revocations, only in a self-alert: the issuer's revocation of
	// itself for the identity open when it destroyed itself, sealed to
	// that identity's valid devices (sealForDevices). It is signed by
	// the issuer's device key for the identity, so the notice signature
	// does not cover it.
	Revocations []byte `json:"revocations,omitempty"`
}

// AlertDone is the state 1 of DeviceID on the alert for TargetID,
// signed with that device's device key.
type AlertDone struct {
	TargetID []byte    `json:"target_id"`
	DeviceID []byte    `json:"device_id"`
	Ts       time.Time `json:"ts"`
	Sig      []byte    `json:"sig"`
	SigMLDSA []byte    `json:"sig_mldsa"`
}

// Alert is an open alert for TargetID: its notices and the states 1
// received. A device not in Done is at state 0. The alert closes when
// every device of the network but the target is in Done.
type Alert struct {
	TargetID []byte        `json:"target_id"`
	Notices  []AlertNotice `json:"notices,omitempty"`
	Done     []AlertDone   `json:"done,omitempty"`
}

// Delivery is one message this device still has to deliver to sibling
// To: the exit proof or the alert for device About, or the state of
// device By on the alert for About.
type Delivery struct {
	Kind  string `json:"kind"`
	To    []byte `json:"to"`
	About []byte `json:"about"`
	By    []byte `json:"by,omitempty"`
}

// NetDelivery is a Delivery with its content, read when it is sent.
type NetDelivery struct {
	Kind    string
	About   []byte
	By      []byte
	Exit    *NetProof
	Notices []AlertNotice
	Done    *AlertDone
	Invite  *keymodel.InviteCert
}

func noticeMsg(n AlertNotice) []byte {
	msg := []byte("neutrino-alert-v1")
	for _, f := range [][]byte{[]byte(n.Origin), n.TargetID, n.IssuerID, []byte(n.Ts.UTC().Format(time.RFC3339Nano)), []byte(n.Reason)} {
		msg = appendField(msg, f)
	}
	return msg
}

func alertDoneMsg(s AlertDone) []byte {
	msg := []byte("neutrino-alert-done-v1")
	for _, f := range [][]byte{s.TargetID, s.DeviceID, []byte(s.Ts.UTC().Format(time.RFC3339Nano))} {
		msg = appendField(msg, f)
	}
	return msg
}

// Primary returns the notice that describes a: the remote nuke if any,
// otherwise the earliest.
func (a Alert) Primary() (AlertNotice, bool) {
	var out AlertNotice
	found := false
	for _, n := range a.Notices {
		switch {
		case !found:
			out, found = n, true
		case out.Origin == AlertOriginRemoteNuke:
		case n.Origin == AlertOriginRemoteNuke || n.Ts.Before(out.Ts):
			out = n
		}
	}
	return out, found
}

// Proof returns the network-key proof of a's remote nuke, nil if a has
// none.
func (a Alert) Proof() *NetProof {
	for _, n := range a.Notices {
		if n.Proof != nil {
			p := *n.Proof
			return &p
		}
	}
	return nil
}

// IsDone reports whether deviceID is at state 1 on a.
func (a Alert) IsDone(deviceID []byte) bool {
	for _, s := range a.Done {
		if bytes.Equal(s.DeviceID, deviceID) {
			return true
		}
	}
	return false
}

// validNotice reports whether n is signed by its issuer as known on
// this device.
func (d DeviceSection) validNotice(n AlertNotice) bool {
	if len(n.TargetID) == 0 {
		return false
	}
	switch n.Origin {
	case AlertOriginRemoteNuke:
		p := n.Proof
		return p != nil && p.Kind == NetActionRemoteNuke && bytes.Equal(p.TargetID, n.TargetID) &&
			bytes.Equal(p.EmitterID, n.IssuerID) && p.Ts.Equal(n.Ts) && d.validProof(*p)
	case AlertOriginSelf:
		if !bytes.Equal(n.IssuerID, n.TargetID) {
			return false
		}
	case AlertOriginDuress:
	default:
		return false
	}
	peer, ok := d.siblingPeer(n.IssuerID)
	return ok && devchan.Verify(peer, noticeMsg(n), n.Sig, n.SigMLDSA)
}

// validAlertDone reports whether s is signed by the device it names, as
// known on this device.
func (d DeviceSection) validAlertDone(s AlertDone) bool {
	peer, ok := d.siblingPeer(s.DeviceID)
	return ok && devchan.Verify(peer, alertDoneMsg(s), s.Sig, s.SigMLDSA)
}

// alertIndex returns the index in d.Alerts of the alert for targetID.
func (d DeviceSection) alertIndex(targetID []byte) (int, bool) {
	for i, a := range d.Alerts {
		if bytes.Equal(a.TargetID, targetID) {
			return i, true
		}
	}
	return 0, false
}

// openAlert returns the index of the alert for targetID, opening it.
func (d *DeviceSection) openAlert(targetID []byte) int {
	if i, ok := d.alertIndex(targetID); ok {
		return i
	}
	d.Alerts = append(d.Alerts, Alert{TargetID: append([]byte(nil), targetID...)})
	return len(d.Alerts) - 1
}

// HasAlert reports whether an alert for targetID is open on this device,
// or targetID already left the network.
func (d DeviceSection) HasAlert(targetID []byte) bool {
	_, open := d.alertIndex(targetID)
	return open || d.isDetached(targetID)
}

// mergeNotice adds n to the alert for its target, opening the alert,
// or, for a notice of the same origin and issuer already there, adds the
// confirmations of its remote nuke it lacks; a remote nuke confirmed by
// the network threshold also queues its command for the target. Reports
// whether the alert changed.
func (d *DeviceSection) mergeNotice(n AlertNotice) bool {
	if bytes.Equal(n.TargetID, d.DeviceID) || d.isDetached(n.TargetID) {
		return false
	}
	a := &d.Alerts[d.openAlert(n.TargetID)]
	for i := range a.Notices {
		x := &a.Notices[i]
		if x.Origin != n.Origin || !bytes.Equal(x.IssuerID, n.IssuerID) {
			continue
		}
		if x.Proof == nil || n.Proof == nil || !mergeCosigns(x.Proof, *n.Proof) {
			return false
		}
		if d.proofComplete(*x.Proof) {
			d.queueNuke(*x.Proof)
		}
		return true
	}
	if len(a.Notices) >= maxAlertNotices {
		return false
	}
	a.Notices = append(a.Notices, n)
	if n.Proof != nil && d.proofComplete(*n.Proof) {
		d.queueNuke(*n.Proof)
	}
	return true
}

// mergeDone records s on the alert for its target, opening the alert if
// this device has not received it yet. Reports whether s was new.
func (d *DeviceSection) mergeDone(s AlertDone) bool {
	if bytes.Equal(s.TargetID, d.DeviceID) || bytes.Equal(s.TargetID, s.DeviceID) || d.isDetached(s.TargetID) {
		return false
	}
	a := &d.Alerts[d.openAlert(s.TargetID)]
	if a.IsDone(s.DeviceID) {
		return false
	}
	a.Done = append(a.Done, s)
	return true
}

// queueNuke queues the remote_nuke command p for its target, a sibling,
// until the target acknowledges it or leaves the network.
func (d *DeviceSection) queueNuke(p NetProof) {
	if _, ok := d.siblingIndex(p.TargetID); !ok {
		return
	}
	for _, x := range d.PendingNukes {
		if bytes.Equal(x.TargetID, p.TargetID) {
			return
		}
	}
	d.PendingNukes = append(d.PendingNukes, p)
}

// AlertProgress returns how many of the devices expected to mark a done
// (this device and every sibling not silent, the target excluded) are
// at state 1, and how many are expected.
func (d DeviceSection) AlertProgress(a Alert) (done, total int) {
	expected := [][]byte{d.DeviceID}
	for _, s := range d.Siblings {
		if !s.Silent {
			expected = append(expected, s.DeviceID)
		}
	}
	for _, id := range expected {
		if bytes.Equal(id, a.TargetID) {
			continue
		}
		total++
		if a.IsDone(id) {
			done++
		}
	}
	return done, total
}

// closeCompleteAlerts closes every alert all expected devices marked
// done: its target leaves the network (applyDetach), with the alert's
// remote nuke proof if it has one.
func (d *DeviceSection) closeCompleteAlerts() {
	var closed []Alert
	out := d.Alerts[:0]
	for _, a := range d.Alerts {
		if done, total := d.AlertProgress(a); done < total {
			out = append(out, a)
			continue
		}
		closed = append(closed, a)
	}
	d.Alerts = out
	for _, a := range closed {
		d.ClosedAlerts = append(d.ClosedAlerts, a)
		d.applyDetach(a.TargetID, a.Proof())
	}
}

// pruneClosedAlerts drops the closed alerts whose states were delivered
// to every sibling.
func (d *DeviceSection) pruneClosedAlerts() {
	out := d.ClosedAlerts[:0]
	for _, a := range d.ClosedAlerts {
		for _, x := range d.Outbox {
			if x.Kind == DeliveryAlertDone && bytes.Equal(x.About, a.TargetID) {
				out = append(out, a)
				break
			}
		}
	}
	d.ClosedAlerts = out
}

// alertFor returns the alert for targetID, open or closed with states
// still to deliver.
func (d DeviceSection) alertFor(targetID []byte) (Alert, bool) {
	if i, ok := d.alertIndex(targetID); ok {
		return d.Alerts[i], true
	}
	if i, ok := d.closedAlertIndex(targetID); ok {
		return d.ClosedAlerts[i], true
	}
	return Alert{}, false
}

// queueOut queues one delivery to sibling to, once; never to this
// device nor to the device the message is about.
func (d *DeviceSection) queueOut(kind string, to, about, by []byte) {
	if bytes.Equal(to, about) || bytes.Equal(to, d.DeviceID) {
		return
	}
	for _, x := range d.Outbox {
		if x.Kind == kind && bytes.Equal(x.To, to) && bytes.Equal(x.About, about) && bytes.Equal(x.By, by) {
			return
		}
	}
	d.Outbox = append(d.Outbox, Delivery{Kind: kind, To: append([]byte(nil), to...), About: append([]byte(nil), about...), By: append([]byte(nil), by...)})
}

// queueOutAll queues one delivery to every sibling but except and, for
// a state, the device that signed it.
func (d *DeviceSection) queueOutAll(kind string, about, by, except []byte) {
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, except) || (by != nil && bytes.Equal(s.DeviceID, by)) {
			continue
		}
		d.queueOut(kind, s.DeviceID, about, by)
	}
}

// queueNetStateTo queues for a sibling just admitted every exit proof,
// open alert and state this device holds.
func (d *DeviceSection) queueNetStateTo(to []byte) {
	for _, e := range d.Detached {
		if e.Proof != nil {
			d.queueOut(DeliveryExit, to, e.DeviceID, nil)
		}
	}
	for _, a := range d.Alerts {
		if len(a.Notices) > 0 {
			d.queueOut(DeliveryAlert, to, a.TargetID, nil)
		}
		for _, s := range a.Done {
			if !bytes.Equal(s.DeviceID, to) {
				d.queueOut(DeliveryAlertDone, to, a.TargetID, s.DeviceID)
			}
		}
	}
}

// dropOutbox removes every delivery to id, and every alert and state
// about id; the states of a closed alert for id stay, the devices that
// have not closed it yet need them.
func (d *DeviceSection) dropOutbox(id []byte) {
	_, closed := d.closedAlertIndex(id)
	out := d.Outbox[:0]
	for _, x := range d.Outbox {
		if bytes.Equal(x.To, id) {
			continue
		}
		if bytes.Equal(x.About, id) && (x.Kind == DeliveryAlert || (x.Kind == DeliveryAlertDone && !closed)) {
			continue
		}
		out = append(out, x)
	}
	d.Outbox = out
}

// closedAlertIndex returns the index in d.ClosedAlerts of the alert for
// targetID.
func (d DeviceSection) closedAlertIndex(targetID []byte) (int, bool) {
	for i, a := range d.ClosedAlerts {
		if bytes.Equal(a.TargetID, targetID) {
			return i, true
		}
	}
	return 0, false
}

// dropDelivery removes one delivery.
func (d *DeviceSection) dropDelivery(kind string, to, about, by []byte) bool {
	out := d.Outbox[:0]
	changed := false
	for _, x := range d.Outbox {
		if x.Kind == kind && bytes.Equal(x.To, to) && bytes.Equal(x.About, about) && bytes.Equal(x.By, by) {
			changed = true
			continue
		}
		out = append(out, x)
	}
	d.Outbox = out
	return changed
}

// DeliveriesFor returns, with their content, the exit proofs, alerts and
// states this device still has to deliver to sibling to.
func (u *UnlockedSlot) DeliveriesFor(to []byte) []NetDelivery {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	var out []NetDelivery
	for _, x := range d.Outbox {
		if !bytes.Equal(x.To, to) {
			continue
		}
		nd := NetDelivery{Kind: x.Kind, About: x.About, By: x.By}
		switch x.Kind {
		case DeliveryExit:
			for _, e := range d.Detached {
				if bytes.Equal(e.DeviceID, x.About) && e.Proof != nil {
					p := *e.Proof
					nd.Exit = &p
				}
			}
			for _, p := range d.DetachOrders {
				if nd.Exit == nil && bytes.Equal(p.TargetID, x.About) {
					p := p
					nd.Exit = &p
				}
			}
			if nd.Exit == nil {
				continue
			}
		case DeliveryAlert:
			i, ok := d.alertIndex(x.About)
			if !ok || len(d.Alerts[i].Notices) == 0 {
				continue
			}
			nd.Notices = append([]AlertNotice(nil), d.Alerts[i].Notices...)
		case DeliveryAlertDone:
			a, ok := d.alertFor(x.About)
			if !ok {
				continue
			}
			for _, s := range a.Done {
				if bytes.Equal(s.DeviceID, x.By) {
					s := s
					nd.Done = &s
				}
			}
			if nd.Done == nil {
				continue
			}
		case DeliveryInvite:
			for _, iv := range d.Invites {
				if bytes.Equal(inviteAbout(iv.Cert), x.About) {
					c := iv.Cert
					nd.Invite = &c
				}
			}
			if nd.Invite == nil {
				continue
			}
		default:
			continue
		}
		out = append(out, nd)
	}
	return out
}

// AckDelivery drops the delivery of nd to sibling to, which acknowledged
// it.
func (u *UnlockedSlot) AckDelivery(path string, to []byte, nd NetDelivery) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if !d.dropDelivery(nd.Kind, to, nd.About, nd.By) {
			return false, nil
		}
		d.pruneClosedAlerts()
		return true, nil
	})
}

// receiveExit applies the exit proof p delivered by sender once its
// signers reach the network threshold; a detach not confirmed enough yet
// is kept, with the confirmations it brings, to be confirmed and relayed
// (DetachOrders); signed by a device not known yet, p waits in
// PendingExits. Reports whether p removed its target and whether the
// section changed.
func (d *DeviceSection) receiveExit(p NetProof, sender []byte) (removed, changed bool) {
	if bytes.Equal(p.TargetID, d.DeviceID) || d.isDetached(p.TargetID) {
		return false, false
	}
	if p.Kind != NetActionRemoteNuke && p.Kind != NetActionDetach {
		return false, false
	}
	if _, ok := d.memberKeyID(p.EmitterID); !ok {
		d.keepPendingExit(p)
		return false, true
	}
	if !d.validProof(p) {
		return false, false
	}
	if p.Kind == NetActionDetach {
		held, changed := d.keepDetachOrder(p)
		if !d.proofComplete(held) {
			if changed {
				d.queueOutAll(DeliveryExit, p.TargetID, nil, sender)
			}
			d.dropDelivery(DeliveryExit, sender, p.TargetID, nil)
			return false, changed
		}
		p = held
		d.dropDetachOrder(p.TargetID)
	} else if !d.proofComplete(p) {
		return false, false
	}
	proof := p
	d.applyDetach(p.TargetID, &proof)
	d.dropDelivery(DeliveryExit, sender, p.TargetID, nil)
	return true, true
}

// keepPendingExit stores p in PendingExits, one per emitter and target,
// at most maxPendingExits.
func (d *DeviceSection) keepPendingExit(p NetProof) {
	out := d.PendingExits[:0]
	for _, x := range d.PendingExits {
		if !bytes.Equal(x.EmitterID, p.EmitterID) || !bytes.Equal(x.TargetID, p.TargetID) {
			out = append(out, x)
		}
	}
	d.PendingExits = append(out, p)
	if n := len(d.PendingExits); n > maxPendingExits {
		d.PendingExits = append([]NetProof(nil), d.PendingExits[n-maxPendingExits:]...)
	}
}

// ReceiveExit applies an exit proof delivered by sender (receiveExit).
// removed reports whether its target left the network.
func (u *UnlockedSlot) ReceiveExit(path string, p NetProof, sender []byte) (removed bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		var changed bool
		removed, changed = d.receiveExit(p, sender)
		return changed, nil
	})
	return removed, err
}

// RetryPendingExits applies again every exit proof waiting for its
// signer to become known. removed counts the devices that left the
// network.
func (u *UnlockedSlot) RetryPendingExits(path string) (removed int, err error) {
	d, ok := u.Devices()
	if !ok || len(d.PendingExits) == 0 {
		return 0, nil
	}
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		pending := d.PendingExits
		d.PendingExits = nil
		for _, p := range pending {
			if r, _ := d.receiveExit(p, nil); r {
				removed++
			}
		}
		return true, nil
	})
	return removed, err
}

// ReceiveAlert merges the notices delivered by sender, each valid on
// this device, into the alert for their target and queues every new one
// for the other siblings. isNew reports whether a notice was added,
// opened whether the alert had none before.
func (u *UnlockedSlot) ReceiveAlert(path string, notices []AlertNotice, sender []byte) (isNew, opened bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		kept := false
		for _, n := range notices {
			if !d.validNotice(n) {
				continue
			}
			kept = d.keepSelfDestroyed(n) || kept
			had := false
			if i, ok := d.alertIndex(n.TargetID); ok {
				had = len(d.Alerts[i].Notices) > 0
			}
			if !d.mergeNotice(n) {
				continue
			}
			d.queueOutAll(DeliveryAlert, n.TargetID, nil, sender)
			isNew = true
			opened = opened || !had
		}
		return isNew || kept, nil
	})
	return isNew, opened, err
}

// ReceiveAlertDone records the state s delivered by sender, if valid on
// this device, queues it for the other siblings and closes the alerts
// now complete. isNew reports whether s was new.
func (u *UnlockedSlot) ReceiveAlertDone(path string, s AlertDone, sender []byte) (isNew bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if !d.validAlertDone(s) || !d.mergeDone(s) {
			return false, nil
		}
		d.queueOutAll(DeliveryAlertDone, s.TargetID, s.DeviceID, sender)
		d.closeCompleteAlerts()
		isNew = true
		return true, nil
	})
	return isNew, err
}

// signNotice returns a notice of origin for targetID issued now by this
// device, signed with its device key.
func (d DeviceSection) signNotice(origin string, targetID []byte, reason string) (AlertNotice, error) {
	n := AlertNotice{Origin: origin, TargetID: append([]byte(nil), targetID...), IssuerID: append([]byte(nil), d.DeviceID...), Ts: time.Now().UTC(), Reason: reason}
	var err error
	n.Sig, n.SigMLDSA, err = devchan.Sign(d.devchanSelf(), noticeMsg(n))
	return n, err
}

// EmitAlert issues a duress alarm for sibling targetID, signed with this
// device's device key, opens it locally and queues it for every other
// sibling.
func (u *UnlockedSlot) EmitAlert(path string, targetID []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		n, err := d.signNotice(AlertOriginDuress, targetID, "")
		if err != nil {
			return false, err
		}
		if !d.mergeNotice(n) {
			return false, nil
		}
		d.queueOutAll(DeliveryAlert, targetID, nil, nil)
		return true, nil
	})
}

// SelfAlert returns this device's alert for itself, with the reason of
// the trigger, signed with its device key, without writing anything: a
// trigger sends it to the siblings once the duress identity is
// published.
func (u *UnlockedSlot) SelfAlert(reason string) (AlertNotice, error) {
	d, ok := u.Devices()
	if !ok {
		return AlertNotice{}, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}
	n, err := d.signNotice(AlertOriginSelf, d.DeviceID, reason)
	if err != nil {
		return n, err
	}
	n.Revocations = u.sealSelfRevocation(d.DeviceID)
	return n, nil
}

// sealSelfRevocation revokes this device in the open identity's graph
// and returns the news carrying that revocation, sealed to the
// identity's other valid devices; nil for the decoy identity or without
// such devices.
func (u *UnlockedSlot) sealSelfRevocation(emitterID []byte) []byte {
	ks := u.Identity
	if ks.IsDuress || ks.RevokeSelf() != nil {
		return nil
	}
	recipients := ks.UpdateRecipients()
	if len(recipients) == 0 {
		return nil
	}
	ks.mu.Lock()
	var news keymodel.News
	if ks.ModelGraph != nil {
		news = keymodel.News{SelfRevocations: ks.ModelGraph.News().SelfRevocations}
	}
	ks.mu.Unlock()
	payload, err := json.Marshal(news)
	if err != nil {
		return nil
	}
	sealed, err := sealForDevices(recipients, ks.IdentityPubKey(), emitterID, 0, payload)
	if err != nil {
		return nil
	}
	return sealed
}

// OpenAlertRevocations applies to the open identity's own graph the
// revocations carried by the self-alerts this device holds, open or
// closed, that were sealed to its device for the identity, and saves the
// slot if the graph changed. The probes and the graph_news knocks then
// carry them to the contacts.
func (u *UnlockedSlot) OpenAlertRevocations(path string) (bool, error) {
	if u.Identity.IsDuress {
		return false, nil
	}
	d, ok := u.Devices()
	if !ok {
		return false, nil
	}
	me, err := u.Identity.ModelDevice()
	if err != nil {
		return false, nil
	}
	changed := false
	for _, list := range [][]Alert{d.Alerts, d.ClosedAlerts} {
		for _, a := range list {
			for _, n := range a.Notices {
				if len(n.Revocations) == 0 {
					continue
				}
				_, payload, ok := openForDevice(me, devchan.Blob{EmitterID: n.IssuerID, Content: n.Revocations})
				if !ok {
					continue
				}
				var news keymodel.News
				if json.Unmarshal(payload, &news) != nil {
					continue
				}
				if u.Identity.ApplyOwnNews(news) {
					changed = true
				}
			}
		}
	}
	if !changed {
		return false, nil
	}
	return true, u.SaveSlot(path)
}

// MarkAlertDone sets this device to state 1 on the open alert for
// targetID, signed with its device key, and queues the state for every
// sibling. closed reports whether the alert closed with it.
func (u *UnlockedSlot) MarkAlertDone(path string, targetID []byte) (closed bool, err error) {
	err = u.withDevices(path, func(d *DeviceSection) (bool, error) {
		i, ok := d.alertIndex(targetID)
		if !ok {
			return false, errors.New(i18n.T("keystore.err_alert_not_open"))
		}
		if d.Alerts[i].IsDone(d.DeviceID) {
			return false, nil
		}
		s := AlertDone{TargetID: append([]byte(nil), targetID...), DeviceID: append([]byte(nil), d.DeviceID...), Ts: time.Now().UTC()}
		var err error
		if s.Sig, s.SigMLDSA, err = devchan.Sign(d.devchanSelf(), alertDoneMsg(s)); err != nil {
			return false, err
		}
		d.mergeDone(s)
		d.queueOutAll(DeliveryAlertDone, targetID, d.DeviceID, nil)
		d.closeCompleteAlerts()
		_, open := d.alertIndex(targetID)
		closed = !open
		return true, nil
	})
	return closed, err
}

// IssueRemoteNuke signs, with this device's network key opened with
// password, the remote nuke of targetID, opens its alert, queues the
// alert for every other sibling and the remote_nuke command for the
// target.
func (u *UnlockedSlot) IssueRemoteNuke(path, password string, targetID []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if _, ok := d.siblingIndex(targetID); !ok {
			return false, errors.New(i18n.T("keystore.err_sibling_unknown"))
		}
		if err := d.orderReachable(targetID); err != nil {
			return false, err
		}
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		proof := signNetProof(signer, NetActionRemoteNuke, d.DeviceID, targetID)
		n := AlertNotice{Origin: AlertOriginRemoteNuke, TargetID: proof.TargetID, IssuerID: proof.EmitterID, Ts: proof.Ts, Proof: &proof}
		if !d.mergeNotice(n) {
			d.queueNuke(proof)
		}
		d.queueOutAll(DeliveryAlert, targetID, nil, nil)
		return true, nil
	})
}

// PendingRemoteNuke returns the signed remote_nuke command for targetID
// still waiting for its acknowledgement.
func (u *UnlockedSlot) PendingRemoteNuke(targetID []byte) (NetProof, bool) {
	d, ok := u.Devices()
	if !ok {
		return NetProof{}, false
	}
	for _, p := range d.PendingNukes {
		if bytes.Equal(p.TargetID, targetID) {
			return p, true
		}
	}
	return NetProof{}, false
}

// ClearRemoteNuke removes targetID from the pending remote_nuke
// commands.
func (u *UnlockedSlot) ClearRemoteNuke(path string, targetID []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		out := d.PendingNukes[:0]
		changed := false
		for _, p := range d.PendingNukes {
			if bytes.Equal(p.TargetID, targetID) {
				changed = true
				continue
			}
			out = append(out, p)
		}
		d.PendingNukes = out
		return changed, nil
	})
}

// ValidRemoteNuke reports whether p is a remote_nuke command for this
// device, signed with the network key of a sibling, whichever sibling
// delivered it.
func (u *UnlockedSlot) ValidRemoteNuke(p NetProof) bool {
	d, ok := u.Devices()
	if !ok {
		return false
	}
	return p.Kind == NetActionRemoteNuke && bytes.Equal(p.TargetID, d.DeviceID) && d.validProof(p) && d.proofComplete(p)
}

// DetachSibling asks to remove sibling id from the network, with a
// proof signed by this device's network key opened with password,
// queued for every other sibling: the sibling leaves once the members
// that confirm it reach the network threshold (CosignNetOrder).
func (u *UnlockedSlot) DetachSibling(path, password string, id []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if _, ok := d.siblingIndex(id); !ok {
			return false, errors.New(i18n.T("keystore.err_sibling_unknown"))
		}
		if err := d.orderReachable(id); err != nil {
			return false, err
		}
		signer, err := d.netSigner(password)
		if err != nil {
			return false, err
		}
		proof := signNetProof(signer, NetActionDetach, d.DeviceID, id)
		if d.proofComplete(proof) {
			d.applyDetach(id, &proof)
		} else {
			d.dropDetachOrder(id)
			d.keepDetachOrder(proof)
		}
		d.queueOutAll(DeliveryExit, id, nil, nil)
		return true, nil
	})
}

// isDetached reports whether id was removed from the network.
func (d DeviceSection) isDetached(id []byte) bool {
	for _, x := range d.Detached {
		if bytes.Equal(x.DeviceID, id) {
			return true
		}
	}
	return false
}

// MarkSilentSiblings marks, on this device only, every sibling silent
// for longer than limit, and returns the DeviceIDs newly marked. A silent
// sibling stays in the network with its keys, but nobody waits for it: it
// holds no blob back, counts for no alert nor quorum. Each device decides
// on its own: the latest sign of life is relayed, so every sibling sees
// the same silence. It comes back by itself with its next sign of life
// (comeBack).
func (u *UnlockedSlot) MarkSilentSiblings(path string, limit time.Duration) ([][]byte, error) {
	var out [][]byte
	err := u.withDevices(path, func(d *DeviceSection) (bool, error) {
		for i := range d.Siblings {
			s := &d.Siblings[i]
			if !s.Silent && d.silentFor(*s, limit) {
				s.Silent = true
				out = append(out, append([]byte(nil), s.DeviceID...))
			}
		}
		if len(out) > 0 {
			d.closeCompleteAlerts()
		}
		return len(out) > 0, nil
	})
	return out, err
}

// comeBack ends the silence of the sibling at index i, which just gave a
// sign of life, unless an alert is open on it or a remote_nuke command
// waits for it: that one gets its command, and the user sees the alert.
// Reports whether it came back.
func (d *DeviceSection) comeBack(i int) bool {
	s := &d.Siblings[i]
	if !s.Silent || d.HasAlert(s.DeviceID) {
		return false
	}
	for _, p := range d.PendingNukes {
		if bytes.Equal(p.TargetID, s.DeviceID) {
			return false
		}
	}
	s.Silent = false
	return true
}

// silentFor reports whether sibling s gave no sign of life for longer
// than limit, counted from its admission if it never gave one.
func (d DeviceSection) silentFor(s SiblingEntry, limit time.Duration) bool {
	return time.Since(s.SilentSince()) > limit
}

// applyDetach removes device id from the network: from the sibling
// list, from the states of every alert, from the deliveries and the
// pending remote_nuke commands, then closes the alerts no longer
// waiting for it. id is recorded in
// Detached, with proof if any, so data still carrying it never adds it
// back; the proof is queued for every sibling.
func (d *DeviceSection) applyDetach(id []byte, proof *NetProof) {
	if bytes.Equal(id, d.DeviceID) || d.isDetached(id) {
		return
	}
	x := DetachedEntry{DeviceID: append([]byte(nil), id...), Proof: proof}
	if i, ok := d.siblingIndex(id); ok {
		e := d.Siblings[i]
		x.Entry = &e
	}
	d.Detached = append(d.Detached, x)
	d.dropDeliveries(id)
	d.dropOutbox(id)
	sibs := d.Siblings[:0]
	for _, s := range d.Siblings {
		if !bytes.Equal(s.DeviceID, id) {
			sibs = append(sibs, s)
		}
	}
	d.Siblings = sibs
	alerts := d.Alerts[:0]
	for _, a := range d.Alerts {
		if bytes.Equal(a.TargetID, id) {
			continue
		}
		done := a.Done[:0]
		for _, s := range a.Done {
			if !bytes.Equal(s.DeviceID, id) {
				done = append(done, s)
			}
		}
		a.Done = done
		alerts = append(alerts, a)
	}
	d.Alerts = alerts
	nukes := d.PendingNukes[:0]
	for _, p := range d.PendingNukes {
		if !bytes.Equal(p.TargetID, id) {
			nukes = append(nukes, p)
		}
	}
	d.PendingNukes = nukes
	if proof != nil {
		d.queueOutAll(DeliveryExit, id, nil, nil)
	}
	d.closeCompleteAlerts()
	d.pruneClosedAlerts()
}
