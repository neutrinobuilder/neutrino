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
	"crypto/sha256"
	"errors"
	"time"

	"neutrino/internal/keymodel"
)

// DeliveryInvite is the delivery announcing a backup's invitation to a
// sibling.
const DeliveryInvite = "invite"

// maxInvitesSeen bounds DeviceSection.Invites; the oldest is dropped
// first.
const maxInvitesSeen = 64

// InviteSeen is the invitation of a backup as this device learned it:
// made here, or announced by its issuer, with the time it arrived on
// this device's clock.
type InviteSeen struct {
	Issuer []byte              `json:"issuer"`
	Cert   keymodel.InviteCert `json:"cert"`
	At     time.Time           `json:"at"`
}

// inviteAbout is the Delivery.About of an invitation.
func inviteAbout(c keymodel.InviteCert) []byte {
	id := c.Key.ID()
	return id[:]
}

// inviteSeen returns the invitation with key k, if this device knows it.
func (d DeviceSection) inviteSeen(k keymodel.HybridPub) (InviteSeen, bool) {
	id := k.ID()
	for _, x := range d.Invites {
		if x.Cert.Key.ID() == id {
			return x, true
		}
	}
	return InviteSeen{}, false
}

// keepInvite records x unless known, and reports whether it was new.
func (d *DeviceSection) keepInvite(x InviteSeen) bool {
	if _, ok := d.inviteSeen(x.Cert.Key); ok {
		return false
	}
	d.Invites = append(d.Invites, x)
	if len(d.Invites) > maxInvitesSeen {
		d.Invites = d.Invites[len(d.Invites)-maxInvitesSeen:]
	}
	return true
}

// AnnounceInvite records the invitation of a backup made here and
// queues its announcement to every sibling, which notes when it
// arrives: a device born later from the backup of a device no longer
// among the user's shows whether the backup was announced before the
// time of a seizure.
func (u *UnlockedSlot) AnnounceInvite(path string, inv Invite) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		if !d.keepInvite(InviteSeen{Issuer: append([]byte(nil), d.DeviceID...), Cert: inv.Cert, At: time.Now().UTC()}) {
			return false, nil
		}
		d.queueOutAll(DeliveryInvite, inviteAbout(inv.Cert), nil, nil)
		return true, nil
	})
}

// memberNetKey returns the network key of member issuer, a sibling or a
// device that left the network.
func (d DeviceSection) memberNetKey(issuer []byte) (keymodel.KeyID, keymodel.HybridPub, bool) {
	if i, ok := d.siblingIndex(issuer); ok {
		return d.Siblings[i].Device.ID(), d.Siblings[i].NetKey, true
	}
	for _, e := range d.Detached {
		if bytes.Equal(e.DeviceID, issuer) && e.Entry != nil {
			return e.Entry.Device.ID(), e.Entry.NetKey, true
		}
	}
	return keymodel.KeyID{}, keymodel.HybridPub{}, false
}

// errInviteIssuerUnknown: the issuer of a forwarded invitation is not
// known here yet.
var errInviteIssuerUnknown = errors.New("invitation of a device not known yet")

// ReceiveInvite records the invitation of issuer (the sender itself, or
// a member whose invitation the sender forwards), signed by issuer's
// network key, with the time it arrived here: the time compared with a
// seizure is never one the backup's maker writes, and an attacker can
// only move it later.
func (u *UnlockedSlot) ReceiveInvite(path string, issuer []byte, cert keymodel.InviteCert) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		id, key, ok := d.memberNetKey(issuer)
		if bytes.Equal(issuer, d.DeviceID) {
			id, key, ok = d.MemberID(), d.NetKey, true
		}
		if !ok {
			// The issuer's entry has not arrived yet: unacknowledged,
			// the sender tries again.
			return false, errInviteIssuerUnknown
		}
		if !key.Verify(keymodel.InviteMsg(id, cert.Key), cert.IssuerSig) {
			return false, nil
		}
		return d.keepInvite(InviteSeen{Issuer: append([]byte(nil), issuer...), Cert: cert, At: time.Now().UTC()}), nil
	})
}

// JoinAsk is a device to confirm in the sibling network that entered
// with the backup of a device no longer among the user's (IssuerGone:
// left the network) or still in it (the caller checks the identity).
type JoinAsk struct {
	DeviceID    []byte
	Label       string
	Fingerprint string
	// Arrived is when the request arrived, on this device's clock.
	Arrived time.Time
	// Issuer is the DeviceID of the device whose backup it was born
	// from; IssuerLabel its name; IssuerGone that it left the network.
	Issuer      []byte
	IssuerLabel string
	IssuerGone  bool
	// Announced is when the backup's invitation arrived here, zero when
	// it was never announced.
	Announced time.Time
}

// JoinAsks returns the devices to confirm in the sibling network born
// from a backup, with their issuer, not refused by this device.
func (u *UnlockedSlot) JoinAsks() []JoinAsk {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	now := time.Now()
	g := d.network(now)
	var out []JoinAsk
	for _, s := range d.Siblings {
		if st, ok := d.memberState(g, s.DeviceID, now); !ok || st != keymodel.ToConfirm {
			continue
		}
		refused := false
		for _, r := range d.RefusedJoins {
			if bytes.Equal(r, s.DeviceID) {
				refused = true
			}
		}
		if refused {
			continue
		}
		for _, e := range s.Endorsements {
			if e.Invite == nil {
				continue
			}
			a := JoinAsk{DeviceID: s.DeviceID, Label: s.Label, Fingerprint: keymodel.Fingerprint(s.Device), Arrived: s.Admitted}
			for _, o := range append(append([]SiblingEntry(nil), d.Siblings...), detachedEntries(d)...) {
				if o.Device.ID() == e.Signer {
					a.Issuer, a.IssuerLabel = o.DeviceID, o.Label
				}
			}
			if a.Issuer == nil {
				continue
			}
			a.IssuerGone = d.isDetached(a.Issuer)
			if x, ok := d.inviteSeen(e.Invite.Key); ok {
				a.Announced = x.At
			}
			out = append(out, a)
			break
		}
	}
	return out
}

// detachedEntries returns the entries of the devices that left the
// network.
func detachedEntries(d DeviceSection) []SiblingEntry {
	var out []SiblingEntry
	for _, e := range d.Detached {
		if e.Entry != nil {
			x := *e.Entry
			x.DeviceID = e.DeviceID
			out = append(out, x)
		}
	}
	return out
}

// RefuseJoin records that the user refused the device to confirm id:
// JoinAsks no longer offers it.
func (u *UnlockedSlot) RefuseJoin(path string, id []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		for _, r := range d.RefusedJoins {
			if bytes.Equal(r, id) {
				return false, nil
			}
		}
		d.RefusedJoins = append(d.RefusedJoins, append([]byte(nil), id...))
		return true, nil
	})
}

// RemovedState is how the user marked a device of the own identity no
// longer among theirs: no longer in use or broken (Dismissed), or lost
// or seized from Since.
type RemovedState struct {
	Kind  keymodel.RemovalKind
	Since time.Time
	// Revoked: the removal is complete.
	Revoked bool
}

// RemovedStateOf returns how the user marked the device of this identity
// that is sibling sibling, if it was removed or asked to remove.
func (ks *Keystore) RemovedStateOf(sibling []byte) (RemovedState, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	if g == nil {
		return RemovedState{}, false
	}
	now := time.Now().UTC().Unix()
	for _, id := range g.Devices() {
		if !bytes.Equal(ks.ownDeviceLocked(id, now).Sibling, sibling) {
			continue
		}
		if len(g.RemovalRequests(id)) == 0 {
			return RemovedState{}, false
		}
		st0, _ := g.State(id, now)
		revoked := st0 == keymodel.Revoked
		if g.DismissedOnly(id) {
			return RemovedState{Kind: keymodel.Dismissed, Revoked: revoked}, true
		}
		var since int64
		for _, dcl := range g.Declarations(id) {
			if since == 0 || dcl.Since < since {
				since = dcl.Since
			}
		}
		st := RemovedState{Kind: keymodel.Seized, Revoked: revoked}
		if since > 0 {
			st.Since = time.Unix(since, 0)
		}
		return st, true
	}
	return RemovedState{}, false
}

// Returned is a sibling that gave a sign of life again after a silence
// longer than sibling_detach_after, silent from Since, back At.
type Returned struct {
	DeviceID []byte    `json:"device_id"`
	Since    time.Time `json:"since"`
	At       time.Time `json:"at"`
}

// keepReturned records r, replacing an older return of the same device.
func (d *DeviceSection) keepReturned(r Returned) {
	out := d.Returned[:0]
	for _, x := range d.Returned {
		if !bytes.Equal(x.DeviceID, r.DeviceID) {
			out = append(out, x)
		}
	}
	d.Returned = append(out, r)
}

// ReturnedAsks returns the siblings back after a silence the user has not
// answered about yet, still in the network.
func (u *UnlockedSlot) ReturnedAsks() []Returned {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	var out []Returned
	for _, r := range d.Returned {
		if _, ok := d.siblingIndex(r.DeviceID); ok {
			out = append(out, r)
		}
	}
	return out
}

// ReturnedDone closes the question about sibling id back after a
// silence.
func (u *UnlockedSlot) ReturnedDone(path string, id []byte) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		out := d.Returned[:0]
		found := false
		for _, x := range d.Returned {
			if bytes.Equal(x.DeviceID, id) {
				found = true
				continue
			}
			out = append(out, x)
		}
		d.Returned = out
		return found, nil
	})
}

// SelfDestroyed is a sibling that destroyed itself: the reason of the
// trigger (SelfReason*) and when, from its signed self-alert.
type SelfDestroyed struct {
	DeviceID []byte    `json:"device_id"`
	Reason   string    `json:"reason,omitempty"`
	Ts       time.Time `json:"ts"`
}

// maxSelfDestroyed bounds DeviceSection.SelfDestroyed.
const maxSelfDestroyed = 64

// keepSelfDestroyed records the self-alert n, once per device, and
// reports whether it was new.
func (d *DeviceSection) keepSelfDestroyed(n AlertNotice) bool {
	if n.Origin != AlertOriginSelf || bytes.Equal(n.TargetID, d.DeviceID) {
		return false
	}
	for _, x := range d.SelfDestroyed {
		if bytes.Equal(x.DeviceID, n.TargetID) {
			return false
		}
	}
	d.SelfDestroyed = append(d.SelfDestroyed, SelfDestroyed{DeviceID: append([]byte(nil), n.TargetID...), Reason: n.Reason, Ts: n.Ts})
	if len(d.SelfDestroyed) > maxSelfDestroyed {
		d.SelfDestroyed = d.SelfDestroyed[len(d.SelfDestroyed)-maxSelfDestroyed:]
	}
	return true
}

// SelfDestroyedList returns the siblings that destroyed themselves.
func (u *UnlockedSlot) SelfDestroyedList() []SelfDestroyed {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	return append([]SelfDestroyed(nil), d.SelfDestroyed...)
}

// selfDestroyedItem identifies, among the decisions of an identity, the
// notice about sibling id that destroyed itself.
func selfDestroyedItem(id []byte) keymodel.KeyID {
	return keymodel.KeyID(sha256.Sum256(append([]byte("neutrino-self-destroyed-v1"), id...)))
}

// SelfDestroyedAsks returns, among list, the siblings that hosted this
// identity, its device among them, and that this identity has not been
// told about yet.
func (ks *Keystore) SelfDestroyedAsks(list []SelfDestroyed) []SelfDestroyed {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	if g == nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	dec := ks.decisionsLocked()
	var out []SelfDestroyed
	for _, x := range list {
		if !dec.IsNew(selfDestroyedItem(x.DeviceID)) {
			continue
		}
		for _, id := range g.Devices() {
			if bytes.Equal(ks.ownDeviceLocked(id, now).Sibling, x.DeviceID) {
				out = append(out, x)
				break
			}
		}
	}
	return out
}

// SelfDestroyedSeen records that this identity was told about sibling id
// that destroyed itself.
func (ks *Keystore) SelfDestroyedSeen(id []byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.decideLocked(selfDestroyedItem(id))
}

// SeizedMark is a sibling the user marked lost or seized, from Since.
// Confirmed: the user confirmed another device's remote nuke of it,
// which asks its removal in every identity at its opening with no
// question (ApplySelfAlerts); otherwise each identity asks it.
type SeizedMark struct {
	DeviceID  []byte    `json:"device_id"`
	Since     time.Time `json:"since"`
	Confirmed bool      `json:"confirmed,omitempty"`
}

// MarkSeized records that the user marked sibling id lost or seized from
// since, for the identities of this file it hosted; the oldest time
// given stays.
func (u *UnlockedSlot) MarkSeized(path string, id []byte, since time.Time) error {
	return u.withDevices(path, func(d *DeviceSection) (bool, error) {
		return d.markSeized(id, since, false), nil
	})
}

// markSeized records sibling id seized from since, keeping the oldest
// time; confirmed sets SeizedMark.Confirmed, never cleared. Reports a
// change.
func (d *DeviceSection) markSeized(id []byte, since time.Time, confirmed bool) bool {
	if since.IsZero() {
		since = time.Now()
	}
	for i, x := range d.Seized {
		if bytes.Equal(x.DeviceID, id) {
			changed := false
			if since.Before(x.Since) {
				d.Seized[i].Since, changed = since.UTC(), true
			}
			if confirmed && !x.Confirmed {
				d.Seized[i].Confirmed, changed = true, true
			}
			return changed
		}
	}
	d.Seized = append(d.Seized, SeizedMark{DeviceID: append([]byte(nil), id...), Since: since.UTC(), Confirmed: confirmed})
	return true
}

// SeizedMarks returns the siblings marked lost or seized.
func (u *UnlockedSlot) SeizedMarks() []SeizedMark {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	return append([]SeizedMark(nil), d.Seized...)
}

// SeizedAsk is a device of this identity hosted by a sibling marked
// lost or seized with another identity, not removed yet by this device.
type SeizedAsk struct {
	Device OwnDevice
	Since  time.Time
}

// SeizedAsks returns, among marks, the devices of this identity on a
// sibling marked lost or seized that this device has not asked to
// remove yet.
func (ks *Keystore) SeizedAsks(marks []SeizedMark) []SeizedAsk {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g := ks.ModelGraph
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if g == nil || err != nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	var out []SeizedAsk
	for _, mk := range marks {
		for _, id := range g.Devices() {
			d := ks.ownDeviceLocked(id, now)
			if !bytes.Equal(d.Sibling, mk.DeviceID) || d.State == keymodel.Revoked || id == me.ID() {
				continue
			}
			asked := false
			for _, r := range g.RemovalRequests(id) {
				if r.Signer == me.ID() {
					asked = true
				}
			}
			if !asked {
				out = append(out, SeizedAsk{Device: d, Since: mk.Since})
			}
		}
	}
	return out
}
