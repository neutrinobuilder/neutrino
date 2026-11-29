package keymodel

import "time"

// Renewal extends a device's validity at a holder. The device writes the
// time and the requested end; the holder accepts it only if the written
// time is within ClockWindow of its own clock, and never gives more than
// MaxRenewal from its own clock.
type Renewal struct {
	Root    KeyID     `json:"root"`
	Device  KeyID     `json:"device"`
	Written int64     `json:"written"`
	Until   int64     `json:"until"`
	Sig     HybridSig `json:"sig"`
}

// RenewalMsg is the message a device signs to renew itself.
func RenewalMsg(root, device KeyID, written, until int64) []byte {
	return newEncoder("renewal").id(root).id(device).i64(written).i64(until).out()
}

// NewRenewal signs a renewal with the device's own key.
func NewRenewal(root KeyID, k *DeviceKey, written, until int64) Renewal {
	id := k.ID()
	return Renewal{Root: root, Device: id, Written: written, Until: until,
		Sig: k.signer.sign(RenewalMsg(root, id, written, until))}
}

// AddRenewal applies a renewal at the holder's time now.
func (g *Graph) AddRenewal(r Renewal, now int64) error {
	if r.Root != g.root.ID() {
		return ErrWrongRoot
	}
	n, ok := g.nodes[r.Device]
	if !ok {
		return ErrUnknownDevice
	}
	if !n.signKey.verify(RenewalMsg(r.Root, r.Device, r.Written, r.Until), r.Sig) {
		return ErrBadSignature
	}
	if d := r.Written - now; d > ClockWindow || d < -ClockWindow {
		return ErrClock
	}
	exp := r.Until
	if max := now + MaxRenewal; exp > max {
		exp = max
	}
	if exp > n.expiry {
		n.expiry = exp
	}
	rc := r
	n.renewal = &rc
	return nil
}

// LastRenewal returns the last renewal a device sent, to forward it to the
// other devices of the identity.
func (g *Graph) LastRenewal(id KeyID) (Renewal, bool) {
	n, ok := g.nodes[id]
	if !ok || n.renewal == nil {
		return Renewal{}, false
	}
	return *n.renewal, true
}

// Expiry returns when a device stops being valid at the holder.
func (g *Graph) Expiry(id KeyID) (int64, bool) {
	n, ok := g.nodes[id]
	if !ok {
		return 0, false
	}
	return n.expiry, true
}

// RemovalKind says why the user asked to remove a device.
type RemovalKind uint8

const (
	// Dismissed: "no longer in use or broken, but in my possession".
	Dismissed RemovalKind = 1
	// Seized: "lost or seized".
	Seized RemovalKind = 2
)

// RemovalRequest is one device's signature asking to remove another
// device of the same identity. S of them from active devices remove it.
// Issued orders it against a withdrawal by the same signer: for each
// target and signer only the latest of the two counts, so a request
// taken back cannot be put back by replaying it.
type RemovalRequest struct {
	Root   KeyID       `json:"root"`
	Target KeyID       `json:"target"`
	Kind   RemovalKind `json:"kind"`
	Signer KeyID       `json:"signer"`
	Issued int64       `json:"issued"`
	Sig    HybridSig   `json:"sig"`
}

// RemovalMsg is the message signed by a device asking for a removal. The
// kind is not signed: requests of either kind sum up.
func RemovalMsg(root, target KeyID, issued int64) []byte {
	return newEncoder("removal").id(root).id(target).i64(issued).out()
}

// NewRemovalRequest signs a removal request with a device key.
func NewRemovalRequest(root, target KeyID, kind RemovalKind, k *DeviceKey, issued int64) RemovalRequest {
	return RemovalRequest{Root: root, Target: target, Kind: kind, Signer: k.ID(), Issued: issued,
		Sig: k.signer.sign(RemovalMsg(root, target, issued))}
}

// AddRemoval records a removal request, unless the signer already has a
// request or a withdrawal on the target issued at the same time or later
// (ErrDuplicate).
func (g *Graph) AddRemoval(r RemovalRequest) error {
	if r.Root != g.rootID() {
		return ErrWrongRoot
	}
	if _, ok := g.nodes[r.Target]; !ok {
		return ErrUnknownDevice
	}
	signer, ok := g.nodes[r.Signer]
	if !ok {
		return ErrUnknownDevice
	}
	if !signer.signKey.verify(RemovalMsg(r.Root, r.Target, r.Issued), r.Sig) {
		return ErrBadSignature
	}
	if !g.newerThanSigned(r.Target, r.Signer, r.Issued) {
		return ErrDuplicate
	}
	if g.removals[r.Target] == nil {
		g.removals[r.Target] = map[KeyID]RemovalRequest{}
	}
	g.removals[r.Target][r.Signer] = r
	delete(g.withdrawals[r.Target], r.Signer)
	return nil
}

// newerThanSigned reports whether issued is later than the request and
// the withdrawal signer holds on target.
func (g *Graph) newerThanSigned(target, signer KeyID, issued int64) bool {
	if r, ok := g.removals[target][signer]; ok && r.Issued >= issued {
		return false
	}
	if w, ok := g.withdrawals[target][signer]; ok && w.Issued >= issued {
		return false
	}
	return true
}

// Withdrawal takes back a removal request.
type Withdrawal struct {
	Root   KeyID     `json:"root"`
	Target KeyID     `json:"target"`
	Signer KeyID     `json:"signer"`
	Issued int64     `json:"issued"`
	Sig    HybridSig `json:"sig"`
}

// WithdrawalMsg is the message signed to take back a removal request.
func WithdrawalMsg(root, target KeyID, issued int64) []byte {
	return newEncoder("removal-withdrawal").id(root).id(target).i64(issued).out()
}

// NewWithdrawal signs a withdrawal with a device key.
func NewWithdrawal(root, target KeyID, k *DeviceKey, issued int64) Withdrawal {
	return Withdrawal{Root: root, Target: target, Signer: k.ID(), Issued: issued,
		Sig: k.signer.sign(WithdrawalMsg(root, target, issued))}
}

// AddWithdrawal removes the signer's request on the target and keeps the
// withdrawal, unless the signer signed something later on it.
func (g *Graph) AddWithdrawal(w Withdrawal) error {
	if w.Root != g.rootID() {
		return ErrWrongRoot
	}
	if _, ok := g.nodes[w.Target]; !ok {
		return ErrUnknownDevice
	}
	signer, ok := g.nodes[w.Signer]
	if !ok {
		return ErrUnknownDevice
	}
	if !signer.signKey.verify(WithdrawalMsg(w.Root, w.Target, w.Issued), w.Sig) {
		return ErrBadSignature
	}
	if !g.newerThanSigned(w.Target, w.Signer, w.Issued) {
		return ErrDuplicate
	}
	delete(g.removals[w.Target], w.Signer)
	if g.withdrawals[w.Target] == nil {
		g.withdrawals[w.Target] = map[KeyID]Withdrawal{}
	}
	g.withdrawals[w.Target][w.Signer] = w
	return nil
}

// SelfRevocation is the revocation a device signs at birth and sends
// itself, or through its rescue pod, when it destroys itself.
type SelfRevocation struct {
	Root   KeyID     `json:"root"`
	Device KeyID     `json:"device"`
	Sig    HybridSig `json:"sig"`
}

// SelfRevocationMsg is the message a device signs to revoke itself.
func SelfRevocationMsg(root, device KeyID) []byte {
	return newEncoder("self-revocation").id(root).id(device).out()
}

// NewSelfRevocation signs a device's own revocation.
func NewSelfRevocation(root KeyID, k *DeviceKey) SelfRevocation {
	id := k.ID()
	return SelfRevocation{Root: root, Device: id, Sig: k.signer.sign(SelfRevocationMsg(root, id))}
}

// AddSelfRevocation revokes a device with its own signature.
func (g *Graph) AddSelfRevocation(r SelfRevocation) error {
	if r.Root != g.rootID() {
		return ErrWrongRoot
	}
	n, ok := g.nodes[r.Device]
	if !ok {
		return ErrUnknownDevice
	}
	if !n.signKey.verify(SelfRevocationMsg(r.Root, r.Device), r.Sig) {
		return ErrBadSignature
	}
	if _, ok := g.selfRevoked[r.Device]; ok {
		return ErrDuplicate
	}
	g.selfRevoked[r.Device] = r
	return nil
}

// Declaration states from when a device has been out of the user's hands,
// and which devices it endorsed before that time: once S active devices
// have declared, the oldest time wins and the device's endorsements on
// devices outside its list decay.
type Declaration struct {
	Root   KeyID     `json:"root"`
	Target KeyID     `json:"target"`
	Since  int64     `json:"since"`
	Legit  []KeyID   `json:"legit"`
	Signer KeyID     `json:"signer"`
	Sig    HybridSig `json:"sig"`
}

// DeclarationMsg is the message signed by a declaring device.
func DeclarationMsg(root, target KeyID, since int64, legit []KeyID) []byte {
	return newEncoder("seizure-declaration").id(root).id(target).i64(since).ids(legit).out()
}

// NewDeclaration signs a seizure declaration with a device key.
func NewDeclaration(root, target KeyID, since int64, legit []KeyID, k *DeviceKey) Declaration {
	return Declaration{Root: root, Target: target, Since: since, Legit: append([]KeyID(nil), legit...),
		Signer: k.ID(), Sig: k.signer.sign(DeclarationMsg(root, target, since, legit))}
}

// AddDeclaration records a seizure declaration.
func (g *Graph) AddDeclaration(d Declaration) error {
	if d.Root != g.rootID() {
		return ErrWrongRoot
	}
	if _, ok := g.nodes[d.Target]; !ok {
		return ErrUnknownDevice
	}
	signer, ok := g.nodes[d.Signer]
	if !ok {
		return ErrUnknownDevice
	}
	if !signer.signKey.verify(DeclarationMsg(d.Root, d.Target, d.Since, d.Legit), d.Sig) {
		return ErrBadSignature
	}
	if old, ok := g.declarations[d.Target][d.Signer]; ok && string(DeclarationMsg(old.Root, old.Target, old.Since, old.Legit)) == string(DeclarationMsg(d.Root, d.Target, d.Since, d.Legit)) {
		return ErrDuplicate
	}
	if g.declarations[d.Target] == nil {
		g.declarations[d.Target] = map[KeyID]Declaration{}
	}
	g.declarations[d.Target][d.Signer] = d
	return nil
}

// LegitBefore returns the devices endorsed by target that entered before
// the holder's sibling saw time since: what a declaring sibling puts in
// its declaration. entered gives, for each device, when this sibling saw
// it enter.
func (g *Graph) LegitBefore(target KeyID, since int64, entered map[KeyID]int64) []KeyID {
	var out []KeyID
	for _, id := range g.order {
		n := g.nodes[id]
		endorsed := false
		for _, e := range n.cert.Endorsements {
			if e.Signer == target {
				endorsed = true
				break
			}
		}
		if t, ok := entered[id]; endorsed && ok && t < since {
			out = append(out, id)
		}
	}
	return out
}

// Pending reports whether a device has removal requests from active
// devices: on a sibling, such a device receives nothing of the identity.
func (g *Graph) Pending(target KeyID, now int64) bool {
	ev := g.evaluate(now)
	return g.countSigners(g.removals[target], target, ev.active) > 0
}

func (g *Graph) rootID() KeyID {
	if g.rooted {
		return g.root.ID()
	}
	return KeyID{}
}

// News is what a device tells the holders of its identity's graph beyond
// the certificates: removal requests, withdrawals, seizure declarations
// and devices' own revocations, each signed by its author. Whoever holds
// the graph applies it with ApplyNews and computes the states itself.
type News struct {
	Removals        []RemovalRequest `json:"removals,omitempty"`
	Withdrawals     []Withdrawal     `json:"withdrawals,omitempty"`
	Declarations    []Declaration    `json:"declarations,omitempty"`
	SelfRevocations []SelfRevocation `json:"self_revocations,omitempty"`
	// Threshold is the latest change of the threshold, applied or still
	// collecting endorsements.
	Threshold *ThresholdChange `json:"threshold,omitempty"`
	Refusals  []Refusal        `json:"refusals,omitempty"`
}

// Empty reports whether n carries nothing.
func (n News) Empty() bool {
	return len(n.Removals)+len(n.Withdrawals)+len(n.Declarations)+len(n.SelfRevocations)+len(n.Refusals) == 0 && n.Threshold == nil
}

// News returns every signed item of the graph, in topological order of
// the devices concerned.
func (g *Graph) News() News {
	var n News
	for _, id := range g.order {
		for _, signer := range g.order {
			if r, ok := g.removals[id][signer]; ok {
				n.Removals = append(n.Removals, r)
			}
			if w, ok := g.withdrawals[id][signer]; ok {
				n.Withdrawals = append(n.Withdrawals, w)
			}
			if d, ok := g.declarations[id][signer]; ok {
				n.Declarations = append(n.Declarations, d)
			}
		}
		if r, ok := g.selfRevoked[id]; ok && len(r.Sig.Ed) > 0 {
			n.SelfRevocations = append(n.SelfRevocations, r)
		}
		if r, ok := g.refusals[id]; ok {
			n.Refusals = append(n.Refusals, r)
		}
	}
	if g.thresholdChange != nil {
		t := *g.thresholdChange
		t.Endorsements = append([]Endorsement(nil), t.Endorsements...)
		n.Threshold = &t
	}
	return n
}

// ApplyNews adds every item of n the graph accepts, and reports whether
// anything changed. Items about unknown devices, badly signed, or older
// than what the graph holds are skipped.
func (g *Graph) ApplyNews(n News) bool {
	changed := false
	for _, r := range n.SelfRevocations {
		if g.AddSelfRevocation(r) == nil {
			changed = true
		}
	}
	for _, r := range n.Removals {
		if g.AddRemoval(r) == nil {
			changed = true
		}
	}
	for _, w := range n.Withdrawals {
		if g.AddWithdrawal(w) == nil {
			changed = true
		}
	}
	for _, d := range n.Declarations {
		if g.AddDeclaration(d) == nil {
			changed = true
		}
	}
	for _, r := range n.Refusals {
		if g.AddRefusal(r) == nil {
			changed = true
		}
	}
	if n.Threshold != nil && g.AddThresholdChange(*n.Threshold, time.Now().UTC().Unix()) {
		changed = true
	}
	return changed
}

// AddThresholdChange merges t, a change of the threshold signed by the
// root, with the change the graph holds: the endorsements of active
// devices that verify are added, and the change applies once they reach
// the threshold in force. Reports whether the graph changed.
func (g *Graph) AddThresholdChange(t ThresholdChange, now int64) bool {
	msg := ThresholdChangeMsg(t.Root, t.NewThreshold, t.Seq)
	if !g.rooted || t.Root != g.root.ID() || !g.root.Verify(msg, t.RootSig) {
		return false
	}
	if t.Seq <= g.thresholdSeq || t.NewThreshold < Threshold(g.Known(now)) {
		return false
	}
	held := g.thresholdChange
	if held == nil || !g.thresholdPending || held.Seq != t.Seq || held.NewThreshold != t.NewThreshold {
		if held != nil && g.thresholdPending && held.Seq > t.Seq {
			return false
		}
		c := ThresholdChange{Root: t.Root, NewThreshold: t.NewThreshold, Seq: t.Seq, RootSig: t.RootSig}
		held = &c
	} else {
		c := *held
		c.Endorsements = append([]Endorsement(nil), held.Endorsements...)
		held = &c
	}
	ev := g.evaluate(now)
	have := map[KeyID]bool{}
	for _, e := range held.Endorsements {
		have[e.Signer] = true
	}
	changed := g.thresholdChange == nil || g.thresholdChange.Seq != held.Seq || !g.thresholdPending
	for _, e := range t.Endorsements {
		n, ok := g.nodes[e.Signer]
		if !ok || have[e.Signer] || !ev.active[e.Signer] || !n.signKey.verify(msg, e.Sig) {
			continue
		}
		held.Endorsements = append(held.Endorsements, e)
		have[e.Signer] = true
		changed = true
	}
	if !changed {
		return false
	}
	g.thresholdChange, g.thresholdPending = held, true
	if g.ApplyThresholdChange(*held, now) == nil {
		g.thresholdPending = false
	}
	return true
}

// PendingThreshold returns the change of the threshold still collecting
// endorsements, if any.
func (g *Graph) PendingThreshold() (ThresholdChange, bool) {
	if g.thresholdChange == nil || !g.thresholdPending {
		return ThresholdChange{}, false
	}
	return *g.thresholdChange, true
}

// RemovalCount returns how many active devices, other than the target,
// asked to remove target: it is removed when the count reaches the
// threshold.
func (g *Graph) RemovalCount(target KeyID, now int64) int {
	ev := g.evaluate(now)
	return g.countSigners(g.removals[target], target, ev.active)
}

// RemovalRequests returns the removal requests held on target, in
// topological order of their signers.
func (g *Graph) RemovalRequests(target KeyID) []RemovalRequest {
	var out []RemovalRequest
	for _, signer := range g.order {
		if r, ok := g.removals[target][signer]; ok {
			out = append(out, r)
		}
	}
	return out
}

// Declarations returns the seizure declarations held on target, in
// topological order of their signers.
func (g *Graph) Declarations(target KeyID) []Declaration {
	var out []Declaration
	for _, signer := range g.order {
		if d, ok := g.declarations[target][signer]; ok {
			out = append(out, d)
		}
	}
	return out
}

// EndorsedBy returns the devices whose certificate target endorsed, in
// topological order.
func (g *Graph) EndorsedBy(target KeyID) []KeyID {
	var out []KeyID
	for _, id := range g.order {
		for _, e := range g.nodes[id].cert.Endorsements {
			if e.Signer == target {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// Danger reports whether the identity is in danger for the holder of g:
// a device still to confirm, or a contested device that renewed after
// the latest removal request against it, that is, it spoke while
// contested.
func (g *Graph) Danger(now int64) bool {
	for id, st := range g.States(now) {
		switch st {
		case ToConfirm:
			return true
		case Contested:
			r, ok := g.LastRenewal(id)
			if !ok {
				continue
			}
			var latest int64
			for _, q := range g.RemovalRequests(id) {
				if q.Issued > latest {
					latest = q.Issued
				}
			}
			if r.Written > latest {
				return true
			}
		}
	}
	return false
}

// Reconfirm is a device whose endorsement by a seized device decayed:
// it entered after the declared time, and has to be confirmed again one
// by one.
type Reconfirm struct {
	Device KeyID
	// By is the seized device that brought it in; Since the declared
	// time of the seizure.
	By    KeyID
	Since int64
}

// ToReconfirm returns the devices to confirm again after a seizure
// declaration: not revoked, without enough counted endorsements, and
// endorsed by a revoked device whose declaration leaves them out.
func (g *Graph) ToReconfirm(now int64) []Reconfirm {
	ev := g.evaluate(now)
	decay := g.decayLists(ev.revoked, ev.active)
	var out []Reconfirm
	for _, id := range g.order {
		if ev.revoked[id] || ev.structural[id] {
			continue
		}
		for _, e := range g.nodes[id].cert.Endorsements {
			legit, ok := decay[e.Signer]
			if !ok || legit[id] {
				continue
			}
			d, _ := g.effectiveDeclaration(e.Signer, g.declarations[e.Signer], ev.active)
			out = append(out, Reconfirm{Device: id, By: e.Signer, Since: d.Since})
			break
		}
	}
	return out
}

// Refusal is what a device signs when it is asked to be removed while it
// is in the user's hands: it does not cancel any request, it tells the
// other devices that one of the two, it or the device that asked, is in
// someone else's hands.
type Refusal struct {
	Root   KeyID     `json:"root"`
	Device KeyID     `json:"device"`
	Issued int64     `json:"issued"`
	Sig    HybridSig `json:"sig"`
}

// RefusalMsg is the message a device signs to refuse its removal.
func RefusalMsg(root, device KeyID, issued int64) []byte {
	return newEncoder("refusal").id(root).id(device).i64(issued).out()
}

// NewRefusal signs a device's refusal of its removal.
func NewRefusal(root KeyID, k *DeviceKey, issued int64) Refusal {
	id := k.ID()
	return Refusal{Root: root, Device: id, Issued: issued, Sig: k.signer.sign(RefusalMsg(root, id, issued))}
}

// AddRefusal keeps the latest refusal of a device, signed by it.
func (g *Graph) AddRefusal(r Refusal) error {
	if r.Root != g.rootID() {
		return ErrWrongRoot
	}
	n, ok := g.nodes[r.Device]
	if !ok {
		return ErrUnknownDevice
	}
	if !n.signKey.verify(RefusalMsg(r.Root, r.Device, r.Issued), r.Sig) {
		return ErrBadSignature
	}
	if old, ok := g.refusals[r.Device]; ok && old.Issued >= r.Issued {
		return ErrDuplicate
	}
	g.refusals[r.Device] = r
	return nil
}

// Refusal returns the latest refusal of id.
func (g *Graph) Refusal(id KeyID) (Refusal, bool) {
	r, ok := g.refusals[id]
	return r, ok
}

// RefusalItem identifies a refusal for the decisions of a device.
func RefusalItem(r Refusal) KeyID {
	var id KeyID
	copy(id[:], hashOf(newEncoder("item-refusal").id(r.Root).id(r.Device).i64(r.Issued).out()))
	return id
}
