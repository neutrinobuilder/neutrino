package keymodel

// RootSubstitution replaces an identity's root. It carries the new root,
// the identity keys that go with it (Identity), the devices the new root
// certifies (only those the user indicated as in use) and the threshold
// recomputed on them. It is signed by the old root,
// by the new root (proof of possession) and endorsed by devices known
// under the old root.
type RootSubstitution struct {
	OldRoot      KeyID         `json:"old_root"`
	NewRoot      RootPub       `json:"new_root"`
	Identity     CardLegacy    `json:"identity"`
	Threshold    int           `json:"threshold"`
	Devices      []DevicePub   `json:"devices"`
	Issued       int64         `json:"issued"`
	OldRootSig   HybridSig     `json:"old_root_sig"`
	NewRootSig   HybridSig     `json:"new_root_sig"`
	Endorsements []Endorsement `json:"endorsements,omitempty"`
}

// RootSubstitutionMsg is the message signed by the two roots and the
// endorsing devices.
func RootSubstitutionMsg(old KeyID, newRoot RootPub, identity CardLegacy, threshold int, devices []DevicePub, issued int64) []byte {
	e := newEncoder("root-substitution").id(old)
	newRoot.Sign.encode(e)
	e.bytes(newRoot.Knock).bytes(identity.Identity).bytes(identity.MLKEM).bytes(identity.MLDSA).i64(int64(threshold))
	ids := make([]KeyID, len(devices))
	for i, d := range devices {
		ids[i] = d.ID()
	}
	return e.ids(ids).i64(issued).out()
}

// NewRootSubstitution builds and signs a substitution with both roots.
func NewRootSubstitution(old, newRoot *RootKey, identity CardLegacy, devices []DevicePub, issued int64) RootSubstitution {
	s := RootSubstitution{
		OldRoot:   old.ID(),
		NewRoot:   newRoot.Public(),
		Identity:  identity,
		Threshold: Threshold(len(devices)),
		Devices:   append([]DevicePub(nil), devices...),
		Issued:    issued,
	}
	msg := s.msg()
	s.OldRootSig = old.signer.sign(msg)
	s.NewRootSig = newRoot.signer.sign(msg)
	return s
}

func (s *RootSubstitution) msg() []byte {
	return RootSubstitutionMsg(s.OldRoot, s.NewRoot, s.Identity, s.Threshold, s.Devices, s.Issued)
}

// Endorsed reports whether device id endorsed s.
func (s *RootSubstitution) Endorsed(id KeyID) bool {
	for _, e := range s.Endorsements {
		if e.Signer == id {
			return true
		}
	}
	return false
}

// Merge adds to s the endorsements of other, the same substitution, it
// lacks, each by a device of g, the graph of the old root, whose
// signature verifies. Reports whether s changed.
func (s *RootSubstitution) Merge(other RootSubstitution, g *Graph) bool {
	if s.ID() != other.ID() || g == nil {
		return false
	}
	msg := s.msg()
	changed := false
	for _, e := range other.Endorsements {
		n, ok := g.nodes[e.Signer]
		if !ok || s.Endorsed(e.Signer) || !n.signKey.verify(msg, e.Sig) {
			continue
		}
		s.Endorsements = append(s.Endorsements, e)
		changed = true
	}
	return changed
}

// Endorse adds a device's signature.
func (s *RootSubstitution) Endorse(k *DeviceKey) {
	s.Endorsements = append(s.Endorsements, Endorsement{Signer: k.ID(), Sig: k.signer.sign(s.msg())})
}

// ID identifies the substitution, to tell two concurrent ones apart.
func (s *RootSubstitution) ID() KeyID {
	var id KeyID
	copy(id[:], hashOf(s.msg()))
	return id
}

// SubstitutionVerdict says what a holder does with a substitution.
type SubstitutionVerdict int

const (
	// Rejected: badly signed, or for another identity.
	Rejected SubstitutionVerdict = iota
	// Pending: well signed but without S endorsements of active devices:
	// the holder keeps the old root and decides with an out-of-band
	// verification.
	Pending
	// Apply: S endorsements of active devices known under the old root.
	Apply
)

// Check evaluates a substitution against the holder's graph of the old
// root at the holder's time now.
func (s *RootSubstitution) Check(g *Graph, now int64) SubstitutionVerdict {
	if !g.rooted || s.OldRoot != g.root.ID() || !s.NewRoot.Valid() {
		return Rejected
	}
	if s.Threshold != Threshold(len(s.Devices)) || len(s.Devices) == 0 || len(s.Identity.Identity) != 32 {
		return Rejected
	}
	for _, d := range s.Devices {
		if !d.Valid() {
			return Rejected
		}
	}
	msg := s.msg()
	if !g.root.Verify(msg, s.OldRootSig) || !s.NewRoot.Verify(msg, s.NewRootSig) {
		return Rejected
	}
	ev := g.evaluate(now)
	seen := map[KeyID]bool{}
	count := 0
	for _, e := range s.Endorsements {
		n, ok := g.nodes[e.Signer]
		if !ok || seen[e.Signer] || !ev.active[e.Signer] {
			continue
		}
		if !n.signKey.verify(msg, e.Sig) {
			return Rejected
		}
		seen[e.Signer] = true
		count++
	}
	if count >= g.threshold {
		return Apply
	}
	return Pending
}

// Decide picks, among concurrent substitutions of the same old root, the
// one to apply: only if exactly one has S endorsements. Otherwise none is
// applied, and the holder keeps the old root until an out-of-band
// verification.
func Decide(g *Graph, subs []RootSubstitution, now int64) (RootSubstitution, bool) {
	var winner RootSubstitution
	found := 0
	for _, s := range subs {
		if s.Check(g, now) == Apply {
			if found == 0 || s.ID() != winner.ID() {
				found++
			}
			winner = s
		}
	}
	return winner, found == 1
}

// NewGraphFromSubstitution opens the new graph of an applied substitution:
// the devices it lists are known from the start, certified by the new
// root, and later entries are counted on them alone.
func NewGraphFromSubstitution(s RootSubstitution, now int64) *Graph {
	g := NewGraph(s.NewRoot, s.Threshold)
	for _, d := range s.Devices {
		id := d.ID()
		if _, dup := g.nodes[id]; dup {
			continue
		}
		g.nodes[id] = &node{pub: d, signKey: d.Sign, required: 0, expiry: now + MaxRenewal,
			cert: DeviceCert{Root: s.NewRoot.ID(), Device: d, Issued: s.Issued}}
		g.order = append(g.order, id)
	}
	return g
}

// Certify signs with root, the root of g, the certificates of g's
// devices that lack the root's signature: the devices a substitution
// listed, so that g's chain lets a holder that never saw the
// substitution add them.
func (g *Graph) Certify(root *RootKey) {
	if !g.rooted || root.ID() != g.root.ID() {
		return
	}
	for _, id := range g.order {
		n := g.nodes[id]
		if len(n.cert.RootSig.Ed) == 0 {
			n.cert.RootSig = root.signer.sign(CertMsg(n.cert.Root, n.cert.Device, n.cert.Issued))
		}
	}
}
