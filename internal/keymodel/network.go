package keymodel

import (
	"slices"
	"sort"
)

// The sibling network is a graph with the same rules as the device graph
// of an identity, without a root: a member is the file device key of a
// device, its endorsements are signed with the network key, which opens
// only with the device's network password. The founder enters alone,
// the next with the founder's endorsement, every later one with the
// threshold of the members already valid (BuildNetwork).

// MemberCert lets a device into the sibling network.
type MemberCert struct {
	Member       DevicePub     `json:"member"`
	NetKey       HybridPub     `json:"net_key"`
	Issued       int64         `json:"issued"`
	Endorsements []Endorsement `json:"endorsements,omitempty"`
}

// MemberMsg is the message the network keys of the members endorse.
func MemberMsg(member DevicePub, netKey HybridPub, issued int64) []byte {
	e := newEncoder("network-member")
	member.encode(e)
	netKey.encode(e)
	return e.i64(issued).out()
}

// EndorseMember adds the endorsement of a member's network key; signer is
// the endorsing member's ID (its file device key).
func (c *MemberCert) EndorseMember(signer KeyID, netKey *HybridSigner) {
	c.Endorsements = append(c.Endorsements, Endorsement{Signer: signer,
		Sig: netKey.sign(MemberMsg(c.Member, c.NetKey, c.Issued))})
}

// NewNetworkGraph returns an empty sibling network with its threshold.
func NewNetworkGraph(threshold int) *Graph {
	return newGraph(threshold)
}

// NetMember is one member of the sibling network as a device holds it,
// in the order it learned of them: Gone marks a member that left the
// network, which still counts for the threshold and keeps the
// endorsements it gave.
type NetMember struct {
	Cert MemberCert
	Gone bool
	// Legit, when not nil, lists the only members whose entry this
	// member's confirmations still count for: it left the network
	// removed as seized from a time, and the others entered later.
	Legit []KeyID
}

// BuildNetwork builds the sibling network from members, whatever the
// order the holder learned of them: the state of each member depends
// only on the set of endorsements, so every holder with the same records
// sees the same network. founder, the device that created the network,
// is valid alone; then, round after round, the member not valid yet with
// enough endorsements from members already valid enters, the one whose
// certificate was issued first when several can (then the lowest ID), as
// the network grew: one endorsement while only the founder is
// valid, the threshold of the valid members after that, which never
// falls, except that a single valid member left after the others left
// the network confirms alone. An invitation of a member that left counts
// for nothing. Members that never get there stay to confirm. A founder not
// among members leaves the first of them in its place; the zero KeyID
// means no founder: no member is valid alone. A member whose
// certificate does not fit is skipped. The resulting threshold, of every
// member known, the ones that left included, is the one in force now.
func BuildNetwork(founder KeyID, members []NetMember, now int64) *Graph {
	byID := map[KeyID]NetMember{}
	var ids []KeyID
	for _, m := range members {
		if !m.Cert.Member.Valid() || !m.Cert.NetKey.valid() {
			continue
		}
		id := m.Cert.Member.ID()
		if _, ok := byID[id]; ok {
			continue
		}
		byID[id] = m
		ids = append(ids, id)
	}
	if _, ok := byID[founder]; !ok && len(ids) > 0 && founder != (KeyID{}) {
		founder = ids[0]
	}
	sort.Slice(ids, func(a, b int) bool {
		ia, ib := byID[ids[a]].Cert.Issued, byID[ids[b]].Cert.Issued
		if ia != ib {
			return ia < ib
		}
		return ids[a].Less(ids[b])
	})
	// endorsers[m] lists the members whose endorsement of m verifies and
	// counts, counted[m] those endorsements: the graph holds only them.
	endorsers := map[KeyID][]KeyID{}
	counted := map[KeyID][]Endorsement{}
	for _, id := range ids {
		m := byID[id]
		msg := MemberMsg(m.Cert.Member, m.Cert.NetKey, m.Cert.Issued)
		seen := map[KeyID]bool{}
		for _, e := range m.Cert.Endorsements {
			s, ok := byID[e.Signer]
			if !ok || e.Signer == id || seen[e.Signer] {
				continue
			}
			// The invitation of a member that left the network is never
			// a vote: the device born from that backup enters only with
			// the confirmations of the members still there.
			if e.Invite != nil && s.Gone {
				continue
			}
			if s.Gone && s.Legit != nil && !slices.Contains(s.Legit, id) {
				continue
			}
			if !verifyMemberEndorsement(s.Cert.NetKey, msg, e) {
				continue
			}
			seen[e.Signer] = true
			endorsers[id] = append(endorsers[id], e.Signer)
			counted[id] = append(counted[id], e)
		}
	}
	required := func(valid int) int {
		switch valid {
		case 0:
			return 0
		case 1:
			return 1
		}
		return Threshold(valid)
	}
	g := newGraph(2)
	valid := map[KeyID]bool{}
	// stayed counts the valid members that have not left.
	stayed := 0
	enter := func(id KeyID, req int) {
		m := byID[id]
		c := m.Cert
		c.Endorsements = counted[id]
		if g.insertRequired(c, req, now) != nil {
			return
		}
		if m.Gone {
			g.selfRevoked[id] = SelfRevocation{Device: id}
		}
	}
	if len(ids) > 0 {
		enter(founder, 0)
		valid[founder] = true
		if !byID[founder].Gone {
			stayed++
		}
	}
	for {
		req := required(len(valid))
		var next *KeyID
		for _, id := range ids {
			if valid[id] {
				continue
			}
			n := 0
			for _, s := range endorsers[id] {
				if valid[s] {
					n++
				}
			}
			if n >= req {
				next = &id
				break
			}
		}
		if next == nil {
			break
		}
		enter(*next, req)
		valid[*next] = true
		if !byID[*next].Gone {
			stayed++
		}
	}
	// When every other member left by the user's decision, the one left
	// confirms alone (an attacker cannot cause it: making a member leave
	// takes the network threshold already).
	if stayed == 1 && len(valid) > 1 {
		var last KeyID
		for id := range valid {
			if !byID[id].Gone {
				last = id
			}
		}
		for _, id := range ids {
			if valid[id] || !slices.Contains(endorsers[id], last) {
				continue
			}
			enter(id, 1)
			valid[id] = true
		}
	}
	rest := required(len(valid))
	for _, id := range ids {
		if !valid[id] {
			enter(id, rest)
		}
	}
	if t := Threshold(len(ids)); t > g.threshold {
		g.threshold = t
	}
	return g
}

// verifyMemberEndorsement reports whether e, by the member whose network
// key is signerKey, endorses msg: directly, or through an invitation the
// signer issued.
func verifyMemberEndorsement(signerKey HybridPub, msg []byte, e Endorsement) bool {
	if e.Invite == nil {
		return signerKey.verify(msg, e.Sig)
	}
	return e.Invite.Key.valid() && signerKey.verify(InviteMsg(e.Signer, e.Invite.Key), e.Invite.IssuerSig) && e.Invite.Key.verify(msg, e.Sig)
}

// insertRequired adds a member that needs required endorsements.
func (g *Graph) insertRequired(c MemberCert, required int, now int64) error {
	if err := g.AddMember(c, now); err != nil {
		return err
	}
	g.nodes[c.Member.ID()].required = required
	return nil
}

// InviteCert is the public part of an invitation carried in a backup: a
// key that endorses, for the issuer, the devices born from that backup.
// IssuerSig is the issuer's network-key signature over the key.
type InviteCert struct {
	Key       HybridPub `json:"key"`
	IssuerSig HybridSig `json:"issuer_sig"`
}

// InviteMsg is the message an issuer signs to create an invitation.
func InviteMsg(issuer KeyID, key HybridPub) []byte {
	e := newEncoder("network-invite").id(issuer)
	key.encode(e)
	return e.out()
}

// NewInvite creates an invitation of issuer, signed with its network key,
// and the signer that endorses the members it lets in.
func NewInvite(issuer KeyID, netKey *HybridSigner) (InviteCert, *HybridSigner, error) {
	k, err := GenerateHybridSigner()
	if err != nil {
		return InviteCert{}, nil, err
	}
	pub := k.Public()
	return InviteCert{Key: pub, IssuerSig: netKey.sign(InviteMsg(issuer, pub))}, k, nil
}

// EndorseByInvite adds the endorsement of an invitation of issuer.
func (c *MemberCert) EndorseByInvite(issuer KeyID, inv InviteCert, key *HybridSigner) {
	c.Endorsements = append(c.Endorsements, Endorsement{Signer: issuer, Invite: &inv,
		Sig: key.sign(MemberMsg(c.Member, c.NetKey, c.Issued))})
}

// AddMemberEndorsement adds a later endorsement to a member already
// known.
func (g *Graph) AddMemberEndorsement(target KeyID, e Endorsement) error {
	if g.rooted {
		return ErrWrongRoot
	}
	return g.AddEndorsement(target, e)
}

// Sign signs msg with the hybrid key.
func (s *HybridSigner) Sign(msg []byte) HybridSig { return s.sign(msg) }

// Verify reports whether sig is a valid signature of msg by p.
func (p HybridPub) Verify(msg []byte, sig HybridSig) bool { return p.verify(msg, sig) }

// Valid reports whether p is well-formed key material.
func (p HybridPub) Valid() bool { return p.valid() }

// NetKeyOf returns the network key of a known member.
func (g *Graph) NetKeyOf(id KeyID) (HybridPub, bool) {
	n, ok := g.nodes[id]
	if !ok {
		return HybridPub{}, false
	}
	return n.signKey, true
}

// AddMember adds a device to the sibling network.
func (g *Graph) AddMember(c MemberCert, now int64) error {
	if g.rooted {
		return ErrWrongRoot
	}
	if !c.Member.Valid() || !c.NetKey.valid() {
		return ErrBadKey
	}
	dc := DeviceCert{Device: c.Member, Issued: c.Issued, Endorsements: c.Endorsements}
	return g.insert(c.Member, c.NetKey, dc, MemberMsg(c.Member, c.NetKey, c.Issued), now)
}

// NewNetworkRemoval signs, with a member's network key, the request to
// detach another member (or to destroy it, for a remote nuke).
func NewNetworkRemoval(target, signer KeyID, netKey *HybridSigner, issued int64) RemovalRequest {
	return RemovalRequest{Target: target, Kind: Seized, Signer: signer, Issued: issued,
		Sig: netKey.sign(RemovalMsg(KeyID{}, target, issued))}
}

// ThresholdChange changes the threshold of a graph: raised when devices
// are added, lowered only on a guided proposal after a dismissed device is
// removed, and never below the value for the devices known. It is endorsed
// by S active devices with the threshold in force and, for an identity, by
// the root.
type ThresholdChange struct {
	Root         KeyID         `json:"root"`
	NewThreshold int           `json:"new_threshold"`
	Seq          uint64        `json:"seq"`
	RootSig      HybridSig     `json:"root_sig"`
	Endorsements []Endorsement `json:"endorsements,omitempty"`
}

// ThresholdChangeMsg is the signed message of a threshold change.
func ThresholdChangeMsg(root KeyID, newThreshold int, seq uint64) []byte {
	return newEncoder("threshold-change").id(root).i64(int64(newThreshold)).u64(seq).out()
}

// NewThresholdChange builds a change; root is nil for the sibling network.
func NewThresholdChange(root *RootKey, newThreshold int, seq uint64) ThresholdChange {
	t := ThresholdChange{NewThreshold: newThreshold, Seq: seq}
	if root != nil {
		t.Root = root.ID()
		t.RootSig = root.signer.sign(ThresholdChangeMsg(t.Root, newThreshold, seq))
	}
	return t
}

// Endorse adds a signer's endorsement: a device key for an identity, a
// network key for the sibling network.
func (t *ThresholdChange) Endorse(signer KeyID, key *HybridSigner) {
	t.Endorsements = append(t.Endorsements, Endorsement{Signer: signer,
		Sig: key.sign(ThresholdChangeMsg(t.Root, t.NewThreshold, t.Seq))})
}

// ApplyThresholdChange applies a change with S active endorsements of the
// threshold in force. seq must grow, so an old change cannot be replayed.
func (g *Graph) ApplyThresholdChange(t ThresholdChange, now int64) error {
	msg := ThresholdChangeMsg(t.Root, t.NewThreshold, t.Seq)
	if g.rooted {
		if t.Root != g.root.ID() || !g.root.Verify(msg, t.RootSig) {
			return ErrBadSignature
		}
	} else if !t.Root.IsZero() {
		return ErrWrongRoot
	}
	if t.Seq <= g.thresholdSeq {
		return ErrDuplicate
	}
	if t.NewThreshold < Threshold(g.Known(now)) {
		return ErrBadThreshold
	}
	ev := g.evaluate(now)
	seen := map[KeyID]bool{}
	count := 0
	for _, e := range t.Endorsements {
		n, ok := g.nodes[e.Signer]
		if !ok || seen[e.Signer] || !ev.active[e.Signer] {
			continue
		}
		if !n.signKey.verify(msg, e.Sig) {
			return ErrBadSignature
		}
		seen[e.Signer] = true
		count++
	}
	if count < g.threshold {
		return ErrBadThreshold
	}
	g.threshold = t.NewThreshold
	g.thresholdSeq = t.Seq
	return nil
}

// OrderSigners counts the active members other than the target that
// endorsed an order on it (a remote nuke): the order is valid when the
// count reaches the threshold.
func (g *Graph) OrderSigners(target KeyID, msg []byte, ends []Endorsement, now int64) (int, error) {
	ev := g.evaluate(now)
	seen := map[KeyID]bool{}
	count := 0
	for _, e := range ends {
		n, ok := g.nodes[e.Signer]
		if !ok || seen[e.Signer] || e.Signer == target || !ev.active[e.Signer] {
			continue
		}
		if !n.signKey.verify(msg, e.Sig) {
			return 0, ErrBadSignature
		}
		seen[e.Signer] = true
		count++
	}
	return count, nil
}

// NukeMsg is the message the members endorse to destroy a target.
func NukeMsg(target KeyID, issued int64) []byte {
	return newEncoder("remote-nuke").id(target).i64(issued).out()
}

// EndorseBy adds the endorsement of device k of an identity.
func (t *ThresholdChange) EndorseBy(k *DeviceKey) {
	t.Endorse(k.ID(), k.signer)
}

// ThresholdSeq is the sequence number of the latest threshold change
// applied.
func (g *Graph) ThresholdSeq() uint64 { return g.thresholdSeq }

// DismissedOnly reports whether id is revoked only by requests that call
// it no longer in use or broken, never lost or seized.
func (g *Graph) DismissedOnly(id KeyID) bool {
	reqs := g.removals[id]
	if len(reqs) == 0 {
		return false
	}
	for _, r := range reqs {
		if r.Kind != Dismissed {
			return false
		}
	}
	return true
}
