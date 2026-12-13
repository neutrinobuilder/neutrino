package keymodel

import "sort"

// State is the state of a device at a holder (a contact or a sibling).
type State int

const (
	// Valid: enough valid endorsements, not removed, not expired.
	Valid State = iota
	// ToConfirm: entered with fewer endorsements than required; it becomes
	// valid with the missing endorsements or an out-of-band confirmation.
	ToConfirm
	// Contested: valid, but at least one valid device asked to remove it,
	// with fewer than S signatures.
	Contested
	// Revoked: removed with S signatures, or by its own revocation.
	Revoked
	// Expired: valid, but its last renewal has run out. It is still known
	// (it counts for the threshold) but its signatures no longer count.
	Expired
)

func (s State) String() string {
	switch s {
	case Valid:
		return "valid"
	case ToConfirm:
		return "to-confirm"
	case Contested:
		return "contested"
	case Revoked:
		return "revoked"
	case Expired:
		return "expired"
	}
	return "unknown"
}

// node is one device in the graph.
type node struct {
	pub      DevicePub
	signKey  HybridPub
	cert     DeviceCert
	required int
	msg      []byte
	expiry   int64
	renewal  *Renewal
}

// Graph is the set of devices of an identity as a holder sees it: a
// directed acyclic graph where an edge goes from the device that endorsed
// an entry to the device that entered. The order of insertion is a
// topological order, because a device endorses only devices that enter
// after it.
type Graph struct {
	root         RootPub
	rooted       bool
	expires      bool
	threshold    int
	thresholdSeq uint64
	// thresholdChange is the latest change of the threshold, applied or
	// still collecting endorsements (pending), passed on in the news.
	thresholdChange  *ThresholdChange
	thresholdPending bool
	// refusals holds the latest refusal of its removal of each device.
	refusals map[KeyID]Refusal

	nodes map[KeyID]*node
	order []KeyID

	removals     map[KeyID]map[KeyID]RemovalRequest
	withdrawals  map[KeyID]map[KeyID]Withdrawal
	selfRevoked  map[KeyID]SelfRevocation
	declarations map[KeyID]map[KeyID]Declaration
	confirmed    map[KeyID]bool
}

// NewGraph returns an empty device graph of an identity, with the
// threshold carried by the root-signed device list.
func NewGraph(root RootPub, threshold int) *Graph {
	g := newGraph(threshold)
	g.root, g.rooted, g.expires = root, true, true
	return g
}

func newGraph(threshold int) *Graph {
	if threshold < 2 {
		threshold = 2
	}
	return &Graph{
		threshold:    threshold,
		nodes:        map[KeyID]*node{},
		removals:     map[KeyID]map[KeyID]RemovalRequest{},
		withdrawals:  map[KeyID]map[KeyID]Withdrawal{},
		selfRevoked:  map[KeyID]SelfRevocation{},
		declarations: map[KeyID]map[KeyID]Declaration{},
		confirmed:    map[KeyID]bool{},
		refusals:     map[KeyID]Refusal{},
	}
}

// Root returns the identity root of the graph.
func (g *Graph) Root() RootPub { return g.root }

// Threshold returns the threshold S in force.
func (g *Graph) Threshold() int { return g.threshold }

// Devices returns the IDs of every known device, in topological order.
func (g *Graph) Devices() []KeyID { return append([]KeyID(nil), g.order...) }

// Device returns the public key of a known device.
func (g *Graph) Device(id KeyID) (DevicePub, bool) {
	n, ok := g.nodes[id]
	if !ok {
		return DevicePub{}, false
	}
	return n.pub, true
}

// Cert returns the certificate of a known device.
func (g *Graph) Cert(id KeyID) (DeviceCert, bool) {
	n, ok := g.nodes[id]
	if !ok {
		return DeviceCert{}, false
	}
	return n.cert, true
}

// requiredForNext returns how many endorsements the next device needs:
// none for the first known device, one while the holder has never known
// more than one device (the root plus the only known device), S after.
func (g *Graph) requiredForNext() int {
	switch len(g.order) {
	case 0:
		return 0
	case 1:
		return 1
	}
	return g.threshold
}

// AddDevice adds a device certified by the root. Its endorsements are
// checked against the devices already known; it enters valid or to
// confirm depending on how many there are. now is the holder's clock.
func (g *Graph) AddDevice(c DeviceCert, now int64) error {
	if !g.rooted {
		return ErrWrongRoot
	}
	if c.Root != g.root.ID() {
		return ErrWrongRoot
	}
	if !c.Device.Valid() {
		return ErrBadKey
	}
	if !g.root.Verify(CertMsg(c.Root, c.Device, c.Issued), c.RootSig) {
		return ErrBadSignature
	}
	return g.insert(c.Device, c.Device.Sign, c, CertMsg(c.Root, c.Device, c.Issued), now)
}

func (g *Graph) insert(pub DevicePub, signKey HybridPub, c DeviceCert, msg []byte, now int64) error {
	id := pub.ID()
	if _, ok := g.nodes[id]; ok {
		return ErrDuplicate
	}
	seen := map[KeyID]bool{}
	var kept []Endorsement
	for _, e := range c.Endorsements {
		signer, ok := g.nodes[e.Signer]
		if !ok || seen[e.Signer] {
			continue
		}
		if !g.verifyEndorsement(signer, msg, e) {
			return ErrBadSignature
		}
		seen[e.Signer] = true
		kept = append(kept, e)
	}
	c.Endorsements = kept
	n := &node{pub: pub, signKey: signKey, cert: c, required: g.requiredForNext(), msg: msg}
	if g.expires {
		n.expiry = now + MaxRenewal
	}
	g.nodes[id] = n
	g.order = append(g.order, id)
	return nil
}

// AddRootSig gives a device already known, whose certificate lacks the
// root's signature (a device a root substitution listed, known before
// its owner certified it), the root's signature c carries for the same
// certificate. Reports whether the certificate changed.
func (g *Graph) AddRootSig(c DeviceCert) bool {
	if !g.rooted || c.Root != g.root.ID() {
		return false
	}
	n, ok := g.nodes[c.Device.ID()]
	if !ok || len(n.cert.RootSig.Ed) > 0 || n.cert.Root != c.Root || n.cert.Issued != c.Issued {
		return false
	}
	msg := CertMsg(c.Root, c.Device, c.Issued)
	if !g.root.Verify(msg, c.RootSig) {
		return false
	}
	n.cert.RootSig = c.RootSig
	return true
}

// AddEndorsement adds a later endorsement to a device already known, for
// a device that entered to confirm. The signer may be any known device
// other than the target, whatever the order the holder learned of them:
// the endorsement counts only once the signer is valid without it (base).
func (g *Graph) AddEndorsement(target KeyID, e Endorsement) error {
	n, ok := g.nodes[target]
	if !ok {
		return ErrUnknownDevice
	}
	signer, ok := g.nodes[e.Signer]
	if !ok || e.Signer == target {
		return ErrUnknownDevice
	}
	msg := n.msg
	if msg == nil {
		// A node of an identity graph loaded from its saved form.
		msg = CertMsg(n.cert.Root, n.cert.Device, n.cert.Issued)
	}
	if !g.verifyEndorsement(signer, msg, e) {
		return ErrBadSignature
	}
	for _, old := range n.cert.Endorsements {
		if old.Signer == e.Signer {
			return nil
		}
	}
	n.cert.Endorsements = append(n.cert.Endorsements, e)
	return nil
}

// verifyEndorsement checks e, by signer, over msg: directly with the
// signer's key, or, in the sibling network only, through an invitation
// the signer issued.
func (g *Graph) verifyEndorsement(signer *node, msg []byte, e Endorsement) bool {
	if e.Invite == nil {
		return signer.signKey.verify(msg, e.Sig)
	}
	if g.rooted || !e.Invite.Key.valid() {
		return false
	}
	return signer.signKey.verify(InviteMsg(e.Signer, e.Invite.Key), e.Invite.IssuerSig) &&
		e.Invite.Key.verify(msg, e.Sig)
}

// ConfirmOutOfBand marks a device as confirmed by an out-of-band
// verification of its fingerprint.
func (g *Graph) ConfirmOutOfBand(id KeyID) error {
	if _, ok := g.nodes[id]; !ok {
		return ErrUnknownDevice
	}
	g.confirmed[id] = true
	return nil
}

// evaluation is the result of one computation of the graph.
type evaluation struct {
	revoked    map[KeyID]bool
	structural map[KeyID]bool
	active     map[KeyID]bool
}

// base computes which devices have enough counted endorsements, ignoring
// revocations: starting from none, a device enters once the devices
// already in give it as many endorsements as it requires, round after
// round until none enters, so an endorsement counts only from a signer
// valid without it and devices that endorse each other never let each
// other in. The endorsements a device gave before being revoked still
// count, unless a seizure declaration makes them decay (decay lists the
// devices whose endorsement still counts, for each declared device).
func (g *Graph) base(decay map[KeyID]map[KeyID]bool) map[KeyID]bool {
	b := map[KeyID]bool{}
	for entered := true; entered; {
		entered = false
		for _, id := range g.order {
			if b[id] {
				continue
			}
			n := g.nodes[id]
			count := 0
			for _, e := range n.cert.Endorsements {
				if !b[e.Signer] {
					continue
				}
				if legit, ok := decay[e.Signer]; ok && !legit[id] {
					continue
				}
				count++
			}
			if count >= n.required || g.confirmed[id] {
				b[id], entered = true, true
			}
		}
	}
	return b
}

// evaluate computes revocations and validity together: a revoked device's
// requests and declarations no longer count and, when a seizure
// declaration is effective for it, its endorsements outside the declared
// list decay. Revocations only grow, so the loop ends within one round per
// device.
func (g *Graph) evaluate(now int64) evaluation {
	revoked := map[KeyID]bool{}
	for id := range g.selfRevoked {
		revoked[id] = true
	}
	var ev evaluation
	for round := 0; round <= len(g.order)+1; round++ {
		active := g.activeSet(g.base(nil), revoked, now)
		decay := g.decayLists(revoked, active)
		b := g.base(decay)
		active = g.activeSet(b, revoked, now)
		structural := map[KeyID]bool{}
		for id, ok := range b {
			structural[id] = ok && !revoked[id]
		}
		changed := false
		for target, reqs := range g.removals {
			if revoked[target] {
				continue
			}
			if g.countSigners(reqs, target, active) >= g.threshold {
				revoked[target] = true
				changed = true
			}
		}
		ev = evaluation{revoked: revoked, structural: structural, active: active}
		if !changed {
			break
		}
	}
	return ev
}

func (g *Graph) activeSet(b, revoked map[KeyID]bool, now int64) map[KeyID]bool {
	active := map[KeyID]bool{}
	for id, ok := range b {
		if ok && !revoked[id] && !g.expired(id, now) {
			active[id] = true
		}
	}
	return active
}

// decayLists returns, for every revoked device with an effective seizure
// declaration, the set of devices whose endorsement by it still counts.
func (g *Graph) decayLists(revoked, active map[KeyID]bool) map[KeyID]map[KeyID]bool {
	out := map[KeyID]map[KeyID]bool{}
	for target, decls := range g.declarations {
		if !revoked[target] {
			continue
		}
		d, ok := g.effectiveDeclaration(target, decls, active)
		if !ok {
			continue
		}
		legit := map[KeyID]bool{}
		for _, id := range d.Legit {
			legit[id] = true
		}
		out[target] = legit
	}
	return out
}

// effectiveDeclaration returns the declaration with the oldest time among
// those of active declarers, once at least S of them have declared.
func (g *Graph) effectiveDeclaration(target KeyID, decls map[KeyID]Declaration, active map[KeyID]bool) (Declaration, bool) {
	var valid []Declaration
	for signer, d := range decls {
		if signer == target || !active[signer] {
			continue
		}
		valid = append(valid, d)
	}
	if len(valid) < g.threshold {
		return Declaration{}, false
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].Since != valid[j].Since {
			return valid[i].Since < valid[j].Since
		}
		return valid[i].Signer.Less(valid[j].Signer)
	})
	return valid[0], true
}

func (g *Graph) countSigners(reqs map[KeyID]RemovalRequest, target KeyID, active map[KeyID]bool) int {
	n := 0
	for signer := range reqs {
		if signer != target && active[signer] {
			n++
		}
	}
	return n
}

func (g *Graph) expired(id KeyID, now int64) bool {
	n, ok := g.nodes[id]
	return ok && g.expires && n.expiry != 0 && now > n.expiry
}

// States returns the state of every known device at the holder's time now.
func (g *Graph) States(now int64) map[KeyID]State {
	ev := g.evaluate(now)
	out := map[KeyID]State{}
	for _, id := range g.order {
		switch {
		case ev.revoked[id]:
			out[id] = Revoked
		case !ev.structural[id]:
			out[id] = ToConfirm
		case g.expired(id, now):
			out[id] = Expired
		case g.countSigners(g.removals[id], id, ev.active) > 0:
			out[id] = Contested
		default:
			out[id] = Valid
		}
	}
	return out
}

// Confirmations tells, for device id as the holder of g sees it, the
// devices whose endorsement of it counts now (by), how many it needs
// (required), and the active devices other than id that have not
// endorsed it (missing): those that can still confirm it.
func (g *Graph) Confirmations(id KeyID, now int64) (by []KeyID, required int, missing []KeyID) {
	n, ok := g.nodes[id]
	if !ok {
		return nil, 0, nil
	}
	ev := g.evaluate(now)
	endorsed := map[KeyID]bool{}
	for _, e := range n.cert.Endorsements {
		if endorsed[e.Signer] {
			continue
		}
		endorsed[e.Signer] = true
		if ev.structural[e.Signer] {
			by = append(by, e.Signer)
		}
	}
	for _, other := range g.order {
		if other != id && ev.active[other] && !endorsed[other] {
			missing = append(missing, other)
		}
	}
	return by, n.required, missing
}

// State returns the state of one device.
func (g *Graph) State(id KeyID, now int64) (State, bool) {
	if _, ok := g.nodes[id]; !ok {
		return 0, false
	}
	return g.States(now)[id], true
}

// Active reports whether a device's signatures count now: valid or
// contested.
func (g *Graph) Active(id KeyID, now int64) bool {
	st, ok := g.State(id, now)
	return ok && (st == Valid || st == Contested)
}

// Known returns how many devices are known and not revoked, expired ones
// included: the count the threshold is computed on.
func (g *Graph) Known(now int64) int {
	n := 0
	for _, st := range g.States(now) {
		if st != Revoked {
			n++
		}
	}
	return n
}
