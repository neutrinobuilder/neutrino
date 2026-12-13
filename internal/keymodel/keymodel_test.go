package keymodel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

const t0 int64 = 1_800_000_000

func mustDevice(t *testing.T) *DeviceKey {
	t.Helper()
	k, err := GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustRoot(t *testing.T, b byte) *RootKey {
	t.Helper()
	seed := bytes.Repeat([]byte{b}, 64)
	r, err := RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// identity is a root with its devices and the graph a contact holds.
type identity struct {
	root *RootKey
	keys map[string]*DeviceKey
	g    *Graph
}

func newIdentity(t *testing.T, threshold int) *identity {
	r := mustRoot(t, 7)
	return &identity{root: r, keys: map[string]*DeviceKey{}, g: NewGraph(r.Public(), threshold)}
}

// add certifies a new device, endorsed by the named devices, and adds it
// to the contact's graph.
func (id *identity) add(t *testing.T, name string, now int64, endorsers ...string) KeyID {
	t.Helper()
	k := mustDevice(t)
	c := IssueCert(id.root, k.Public(), now)
	for _, e := range endorsers {
		c.Endorse(id.keys[e])
	}
	if err := id.g.AddDevice(c, now); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	id.keys[name] = k
	return k.ID()
}

func (id *identity) state(t *testing.T, name string, now int64) State {
	t.Helper()
	st, ok := id.g.State(id.keys[name].ID(), now)
	if !ok {
		t.Fatalf("%s unknown", name)
	}
	return st
}

func (id *identity) remove(t *testing.T, target, signer string) {
	t.Helper()
	r := NewRemovalRequest(id.root.ID(), id.keys[target].ID(), Seized, id.keys[signer], t0)
	if err := id.g.AddRemoval(r); err != nil {
		t.Fatalf("removal of %s by %s: %v", target, signer, err)
	}
}

func TestThreshold(t *testing.T) {
	want := map[int]int{0: 2, 1: 2, 2: 2, 3: 2, 4: 2, 5: 3, 6: 3, 7: 4, 9: 5}
	for n, s := range want {
		if got := Threshold(n); got != s {
			t.Errorf("Threshold(%d) = %d, want %d", n, got, s)
		}
		if n >= 3 && n < 2*Threshold(n)-1 {
			t.Errorf("Threshold(%d) violates n >= 2S-1", n)
		}
	}
}

func TestHybridSignatureNeedsBothHalves(t *testing.T) {
	s, err := GenerateHybridSigner()
	if err != nil {
		t.Fatal(err)
	}
	msg := newEncoder("test").str("hello").out()
	sig := s.sign(msg)
	if !s.Public().verify(msg, sig) {
		t.Fatal("valid signature rejected")
	}
	noPQ := HybridSig{Ed: sig.Ed}
	if s.Public().verify(msg, noPQ) {
		t.Fatal("signature without ML-DSA accepted")
	}
	noEd := HybridSig{MLDSA: sig.MLDSA}
	if s.Public().verify(msg, noEd) {
		t.Fatal("signature without Ed25519 accepted")
	}
	bad := HybridSig{Ed: sig.Ed, MLDSA: append([]byte(nil), sig.MLDSA...)}
	bad.MLDSA[10] ^= 1
	if s.Public().verify(msg, bad) {
		t.Fatal("tampered ML-DSA half accepted")
	}
	other := newEncoder("test").str("hellp").out()
	if s.Public().verify(other, sig) {
		t.Fatal("signature verified on another message")
	}
}

func TestDomainSeparation(t *testing.T) {
	root := mustRoot(t, 1)
	k := mustDevice(t)
	rid := root.ID()
	sig := k.signer.sign(RemovalMsg(rid, k.ID(), 1))
	if k.Public().Verify(WithdrawalMsg(rid, k.ID(), 1), sig) {
		t.Fatal("a removal signature verified as a withdrawal")
	}
	if k.Public().Verify(SelfRevocationMsg(rid, k.ID()), sig) {
		t.Fatal("a removal signature verified as a self revocation")
	}
}

func TestDeviceKeyRoundTripAndSeal(t *testing.T) {
	k := mustDevice(t)
	k2, err := DeviceKeyFromBytes(k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if k.ID() != k2.ID() {
		t.Fatal("ID changed after a round trip")
	}
	if !k.Public().Valid() {
		t.Fatal("generated public key not valid")
	}
	sealed, err := k.Public().Seal([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k2.Open(sealed)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open: %q %v", pt, err)
	}
	other := mustDevice(t)
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("another device opened a sealed message")
	}
	if bytes.Equal(k.Public().Sign.Ed, k.Public().EncX) {
		t.Fatal("signing and encryption keys are not distinct")
	}
}

func TestRootFromSeedDeterministic(t *testing.T) {
	a := mustRoot(t, 3)
	b := mustRoot(t, 3)
	c := mustRoot(t, 4)
	if a.ID() != b.ID() {
		t.Fatal("same seed, different roots")
	}
	if a.ID() == c.ID() {
		t.Fatal("different seeds, same root")
	}
	if _, err := RootFromSeed([]byte("short")); err == nil {
		t.Fatal("short seed accepted")
	}
	seed := bytes.Repeat([]byte{3}, 64)
	want := ed25519.NewKeyFromSeed(seed[:32]).Public().(ed25519.PublicKey)
	if !bytes.Equal(a.Public().Sign.Ed, want) {
		t.Fatal("the root's Ed25519 half is not the identity key of the seed")
	}
}

func TestGraphEntryRules(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	if st := id.state(t, "A", t0); st != Valid {
		t.Fatalf("first device: %v", st)
	}
	id.add(t, "B", t0, "A")
	if st := id.state(t, "B", t0); st != Valid {
		t.Fatalf("second device with root and the only known device: %v", st)
	}
	id.add(t, "C", t0, "A")
	if st := id.state(t, "C", t0); st != ToConfirm {
		t.Fatalf("third device with one endorsement out of 2: %v", st)
	}
	id.add(t, "D", t0, "A", "B")
	if st := id.state(t, "D", t0); st != Valid {
		t.Fatalf("device with S endorsements: %v", st)
	}
	if err := id.g.ConfirmOutOfBand(id.keys["C"].ID()); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "C", t0); st != Valid {
		t.Fatalf("device confirmed out of band: %v", st)
	}
}

func TestGraphRejectsBadCertificates(t *testing.T) {
	id := newIdentity(t, 2)
	k := mustDevice(t)
	other := mustRoot(t, 9)
	if err := id.g.AddDevice(IssueCert(other, k.Public(), t0), t0); err != ErrWrongRoot {
		t.Fatalf("certificate of another root: %v", err)
	}
	c := IssueCert(id.root, k.Public(), t0)
	c.Issued++
	if err := id.g.AddDevice(c, t0); err != ErrBadSignature {
		t.Fatalf("tampered certificate: %v", err)
	}
	c.Issued--
	if err := id.g.AddDevice(c, t0); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddDevice(c, t0); err != ErrDuplicate {
		t.Fatalf("duplicate: %v", err)
	}
}

// Paragraph 32 of the librogame: A seized certifies H with the root and A
// alone; with 3 devices H stays to confirm.
func TestSeizedDeviceCannotAddAlone(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.add(t, "H", t0+100, "A")
	if st := id.state(t, "H", t0+100); st != ToConfirm {
		t.Fatalf("H: %v", st)
	}
	if id.g.Active(id.keys["H"].ID(), t0+100) {
		t.Fatal("a device to confirm counts as active")
	}
}

// Paragraphs 20-21 and 33: B and C remove A; A's request on C only
// contests C, and decays when A is revoked.
func TestRemovalAndContest(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.remove(t, "C", "A")
	if st := id.state(t, "C", t0); st != Contested {
		t.Fatalf("C with one request: %v", st)
	}
	if !id.g.Pending(id.keys["C"].ID(), t0) {
		t.Fatal("C should be pending")
	}
	id.remove(t, "A", "B")
	if st := id.state(t, "A", t0); st != Contested {
		t.Fatalf("A with one request: %v", st)
	}
	id.remove(t, "A", "C")
	if st := id.state(t, "A", t0); st != Revoked {
		t.Fatalf("A with two requests: %v", st)
	}
	if st := id.state(t, "C", t0); st != Valid {
		t.Fatalf("C after A revoked: %v", st)
	}
	if id.g.Pending(id.keys["C"].ID(), t0) {
		t.Fatal("A's request still counts after its revocation")
	}
	if st := id.state(t, "B", t0); st != Valid {
		t.Fatalf("B, endorsed by A before the revocation: %v", st)
	}
}

func TestTargetCannotSignOwnRemovalAndWithdrawal(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.remove(t, "A", "A")
	id.remove(t, "A", "B")
	if st := id.state(t, "A", t0); st != Contested {
		t.Fatalf("a device's request on itself counted: %v", st)
	}
	w := NewWithdrawal(id.root.ID(), id.keys["A"].ID(), id.keys["B"], t0+1)
	if err := id.g.AddWithdrawal(w); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "A", t0); st != Valid {
		t.Fatalf("after withdrawal: %v", st)
	}
}

// Paragraph 65: with two devices, mutual requests leave both contested.
func TestTwoDevicesParity(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.remove(t, "A", "B")
	id.remove(t, "B", "A")
	if a, b := id.state(t, "A", t0), id.state(t, "B", t0); a != Contested || b != Contested {
		t.Fatalf("A %v, B %v", a, b)
	}
}

// Decisions 23, 55, paragraph 47: B and C off for a vacation expire but
// stay known; A seized cannot use the single-device exception nor remove
// them; when they come back they are valid again.
func TestVacationExpiryIsNotRemoval(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	late := t0 + 40*24*3600
	if err := id.g.AddRenewal(NewRenewal(id.root.ID(), id.keys["A"], late, late+MaxRenewal), late); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "B", late); st != Expired {
		t.Fatalf("B after 40 days: %v", st)
	}
	if id.g.Known(late) != 3 {
		t.Fatalf("expired devices must stay known: %d", id.g.Known(late))
	}
	id.add(t, "H", late, "A")
	if st := id.state(t, "H", late); st != ToConfirm {
		t.Fatalf("H with A alone while B and C are expired: %v", st)
	}
	id.remove(t, "B", "A")
	id.remove(t, "B", "H")
	if st := id.state(t, "B", late); st == Revoked {
		t.Fatal("B removed by A and a device to confirm")
	}
	back := late + 3600
	if err := id.g.AddRenewal(NewRenewal(id.root.ID(), id.keys["B"], back, back+MaxRenewal), back); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "B", back); st != Contested {
		t.Fatalf("B back from vacation, with A's request: %v", st)
	}
	if err := id.g.AddRenewal(NewRenewal(id.root.ID(), id.keys["C"], back, back+MaxRenewal), back); err != nil {
		t.Fatal(err)
	}
	id.remove(t, "A", "B")
	id.remove(t, "A", "C")
	if st := id.state(t, "A", back); st != Revoked {
		t.Fatalf("A after B and C: %v", st)
	}
	if st := id.state(t, "B", back); st != Valid {
		t.Fatalf("B after A revoked: %v", st)
	}
}

// Decisions 42, 46: a renewal is accepted only within an hour of the
// holder's clock and never for more than 30 days.
func TestRenewalRules(t *testing.T) {
	id := newIdentity(t, 2)
	a := id.add(t, "A", t0)
	far := NewRenewal(id.root.ID(), id.keys["A"], t0-2*3600, t0+MaxRenewal)
	if err := id.g.AddRenewal(far, t0); err != ErrClock {
		t.Fatalf("backdated renewal: %v", err)
	}
	r := NewRenewal(id.root.ID(), id.keys["A"], t0+60, 4_102_444_800)
	if err := id.g.AddRenewal(r, t0); err != nil {
		t.Fatal(err)
	}
	if exp, _ := id.g.Expiry(a); exp != t0+MaxRenewal {
		t.Fatalf("renewal to 2100 not capped: %d", exp)
	}
	if got, ok := id.g.LastRenewal(a); !ok || got.Written != t0+60 {
		t.Fatal("last renewal not kept for forwarding")
	}
	r.Written++
	if err := id.g.AddRenewal(r, t0); err != ErrBadSignature {
		t.Fatalf("tampered renewal: %v", err)
	}
}

// TestSeizureDeclarationDecay: once S active devices declare A seized, A's endorsements on
// devices outside the declared list decay; the oldest time wins.
func TestSeizureDeclarationDecay(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0+10, "A", "B")
	id.add(t, "D", t0+500, "A", "B")
	if st := id.state(t, "D", t0+600); st != Valid {
		t.Fatalf("D before the declaration: %v", st)
	}
	rid := id.root.ID()
	a := id.keys["A"].ID()
	bid := id.keys["B"].ID()
	cid := id.keys["C"].ID()
	id.remove(t, "A", "B")
	id.remove(t, "A", "C")
	if st := id.state(t, "D", t0+600); st != Valid {
		t.Fatalf("D after revocation without declaration: %v", st)
	}
	d1 := NewDeclaration(rid, a, t0+400, []KeyID{bid, cid}, id.keys["B"])
	if err := id.g.AddDeclaration(d1); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "D", t0+600); st != Valid {
		t.Fatalf("one declaration out of 2 already effective: %v", st)
	}
	d2 := NewDeclaration(rid, a, t0+450, []KeyID{bid, cid, id.keys["D"].ID()}, id.keys["C"])
	if err := id.g.AddDeclaration(d2); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "D", t0+600); st != ToConfirm {
		t.Fatalf("D after the oldest declaration excludes it: %v", st)
	}
	if st := id.state(t, "C", t0+600); st != Valid {
		t.Fatalf("C, in the legit list: %v", st)
	}
	d1.Since++
	if err := id.g.AddDeclaration(d1); err != ErrBadSignature {
		t.Fatalf("tampered declaration: %v", err)
	}
}

func TestLegitBefore(t *testing.T) {
	id := newIdentity(t, 2)
	a := id.add(t, "A", t0)
	b := id.add(t, "B", t0, "A")
	c := id.add(t, "C", t0, "A", "B")
	entered := map[KeyID]int64{b: t0 + 10, c: t0 + 100}
	got := id.g.LegitBefore(a, t0+50, entered)
	if len(got) != 1 || got[0] != b {
		t.Fatalf("legit list: %v", got)
	}
}

func TestSelfRevocation(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	if err := id.g.AddSelfRevocation(NewSelfRevocation(id.root.ID(), id.keys["A"])); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "A", t0); st != Revoked {
		t.Fatalf("A after its own revocation: %v", st)
	}
	if st := id.state(t, "B", t0); st != Valid {
		t.Fatalf("B, endorsed by A before: %v", st)
	}
	forged := NewSelfRevocation(id.root.ID(), id.keys["A"])
	forged.Device = id.keys["B"].ID()
	if err := id.g.AddSelfRevocation(forged); err != ErrBadSignature {
		t.Fatalf("revocation of B signed by A: %v", err)
	}
}

// Decisions 25, 52, 54: with S signatures the substitution applies; with
// fewer it waits for the out-of-band verification; two concurrent ones
// without quorum are both left pending.
func TestRootSubstitution(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	newRoot := mustRoot(t, 50)
	user := NewRootSubstitution(id.root, newRoot, testIdentity, []DevicePub{id.keys["B"].Public(), id.keys["C"].Public()}, t0+10)
	user.Endorse(id.keys["B"])
	if v := user.Check(id.g, t0+10); v != Pending {
		t.Fatalf("one endorsement: %v", v)
	}
	user.Endorse(id.keys["C"])
	if v := user.Check(id.g, t0+10); v != Apply {
		t.Fatalf("two endorsements: %v", v)
	}
	attacker := NewRootSubstitution(id.root, mustRoot(t, 51), testIdentity, []DevicePub{id.keys["A"].Public()}, t0+11)
	attacker.Endorse(id.keys["A"])
	if v := attacker.Check(id.g, t0+11); v != Pending {
		t.Fatalf("attacker with one device: %v", v)
	}
	win, ok := Decide(id.g, []RootSubstitution{attacker, user}, t0+12)
	if !ok || win.ID() != user.ID() {
		t.Fatal("the substitution with quorum was not chosen")
	}
	if _, ok := Decide(id.g, []RootSubstitution{attacker}, t0+12); ok {
		t.Fatal("a substitution without quorum was chosen")
	}
	bad := user
	bad.Threshold = 3
	if v := bad.Check(id.g, t0+12); v != Rejected {
		t.Fatalf("threshold not matching the devices: %v", v)
	}
	tampered := user
	tampered.Devices = append([]DevicePub{id.keys["A"].Public()}, user.Devices...)
	tampered.Threshold = Threshold(3)
	if v := tampered.Check(id.g, t0+12); v != Rejected {
		t.Fatalf("tampered device list: %v", v)
	}
}

// TestNewGraphFromSubstitution: the new root opens a new graph, so with one device the
// single-device exception works again.
func TestNewGraphFromSubstitution(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	newRoot := mustRoot(t, 60)
	s := NewRootSubstitution(id.root, newRoot, testIdentity, []DevicePub{id.keys["B"].Public()}, t0)
	g := NewGraphFromSubstitution(s, t0)
	if st, _ := g.State(id.keys["B"].ID(), t0); st != Valid {
		t.Fatalf("B in the new graph: %v", st)
	}
	if _, ok := g.Device(id.keys["A"].ID()); ok {
		t.Fatal("A carried into the new graph")
	}
	n := mustDevice(t)
	c := IssueCert(newRoot, n.Public(), t0+5)
	c.Endorse(id.keys["B"])
	if err := g.AddDevice(c, t0+5); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.State(n.ID(), t0+5); st != Valid {
		t.Fatalf("second device under the new root: %v", st)
	}
}

// A holder that applied a substitution knows the listed devices with
// certificates the new root has not signed yet; the certificate signed
// by the owner (Certify) completes them, and a member or card built from
// the holder's graph then holds together.
func TestAddRootSigAfterSubstitution(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	newRoot := mustRoot(t, 61)
	s := NewRootSubstitution(id.root, newRoot, testIdentity, []DevicePub{id.keys["A"].Public()}, t0)
	holder := NewGraphFromSubstitution(s, t0)
	owner := NewGraphFromSubstitution(s, t0)
	owner.Certify(newRoot)
	a := id.keys["A"].ID()
	unsigned, _ := holder.Cert(a)
	enc, _ := Member{Root: newRoot.Public(), Cert: unsigned, Legacy: testIdentity}.Encode()
	if _, err := DecodeMember(enc); err == nil {
		t.Fatal("member with the unsigned certificate accepted")
	}
	signed, _ := owner.Cert(a)
	forged := signed
	forged.RootSig = id.root.signer.sign(CertMsg(signed.Root, signed.Device, signed.Issued))
	if holder.AddRootSig(forged) {
		t.Fatal("a signature of another root accepted")
	}
	if !holder.AddRootSig(signed) {
		t.Fatal("the owner's signature not taken")
	}
	if holder.AddRootSig(signed) {
		t.Fatal("a certificate already signed changed again")
	}
	got, _ := holder.Cert(a)
	enc, _ = Member{Root: newRoot.Public(), Cert: got, Legacy: testIdentity}.Encode()
	if _, err := DecodeMember(enc); err != nil {
		t.Fatalf("member with the signed certificate: %v", err)
	}
}

// TestThresholdChange: the threshold is lowered only with the threshold in force,
// never below the value for the known devices, never replayed.
func TestThresholdChange(t *testing.T) {
	id := newIdentity(t, 3)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	if st := id.state(t, "C", t0); st != ToConfirm {
		t.Fatalf("C with 2 endorsements out of 3: %v", st)
	}
	if err := id.g.ConfirmOutOfBand(id.keys["C"].ID()); err != nil {
		t.Fatal(err)
	}
	low := NewThresholdChange(id.root, 2, 1)
	low.Endorse(id.keys["A"].ID(), id.keys["A"].Signer())
	low.Endorse(id.keys["B"].ID(), id.keys["B"].Signer())
	if err := id.g.ApplyThresholdChange(low, t0); err != ErrBadThreshold {
		t.Fatalf("lowering with 2 of 3: %v", err)
	}
	low.Endorse(id.keys["C"].ID(), id.keys["C"].Signer())
	if err := id.g.ApplyThresholdChange(low, t0); err != nil {
		t.Fatal(err)
	}
	if id.g.Threshold() != 2 {
		t.Fatalf("threshold %d", id.g.Threshold())
	}
	if err := id.g.ApplyThresholdChange(low, t0); err != ErrDuplicate {
		t.Fatalf("replayed change: %v", err)
	}
	tooLow := NewThresholdChange(id.root, 1, 2)
	tooLow.Endorse(id.keys["A"].ID(), id.keys["A"].Signer())
	tooLow.Endorse(id.keys["B"].ID(), id.keys["B"].Signer())
	if err := id.g.ApplyThresholdChange(tooLow, t0); err != ErrBadThreshold {
		t.Fatalf("threshold below the minimum: %v", err)
	}
}

// Decisions 39, 44, 66: the network graph lets in the second member with
// the first's endorsement and every later one with the network threshold;
// orders need the threshold of members other than the target.
func TestNetworkGraph(t *testing.T) {
	g := NewNetworkGraph(2)
	type member struct {
		file *DeviceKey
		net  *HybridSigner
	}
	ms := map[string]member{}
	add := func(name string, endorsers ...string) KeyID {
		f := mustDevice(t)
		n, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		c := MemberCert{Member: f.Public(), NetKey: n.Public(), Issued: t0}
		for _, e := range endorsers {
			c.EndorseMember(ms[e].file.ID(), ms[e].net)
		}
		if err := g.AddMember(c, t0); err != nil {
			t.Fatal(err)
		}
		ms[name] = member{f, n}
		return f.ID()
	}
	a := add("A")
	b := add("B", "A")
	c := add("C", "A", "B")
	h := add("H1", "A")
	if st, _ := g.State(h, t0); st != ToConfirm {
		t.Fatalf("H1 with only A: %v", st)
	}
	if st, _ := g.State(c, t0); st != Valid {
		t.Fatalf("C: %v", st)
	}
	msg := NukeMsg(b, t0)
	ends := []Endorsement{
		{Signer: a, Sig: ms["A"].net.sign(msg)},
		{Signer: h, Sig: ms["H1"].net.sign(msg)},
	}
	n, err := g.OrderSigners(b, msg, ends, t0)
	if err != nil || n != 1 {
		t.Fatalf("nuke of B by A and a member to confirm: %d %v", n, err)
	}
	ends = append(ends, Endorsement{Signer: c, Sig: ms["C"].net.sign(msg)})
	if n, _ := g.OrderSigners(b, msg, ends, t0); n != 2 {
		t.Fatalf("nuke of B by A and C: %d", n)
	}
	for _, s := range []string{"A"} {
		if err := g.AddRemoval(NewNetworkRemoval(b, ms[s].file.ID(), ms[s].net, t0)); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := g.State(b, t0); st != Contested {
		t.Fatalf("detach of B by A alone: %v", st)
	}
	_ = a
}

// Decisions 2, 9, 39, 44: BuildNetwork lets each member in with the
// threshold in force when it entered, which never falls when a member
// leaves; an invitation endorses for its issuer only while the issuer is
// valid; a later endorsement confirms a member that entered to confirm.
func TestBuildNetwork(t *testing.T) {
	type member struct {
		file *DeviceKey
		net  *HybridSigner
		cert MemberCert
	}
	ms := map[string]*member{}
	var order []string
	newMember := func(name string, endorsers ...string) *member {
		f := mustDevice(t)
		n, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		// Issued in the order the members are created, as the network
		// grew.
		m := &member{file: f, net: n, cert: MemberCert{Member: f.Public(), NetKey: n.Public(), Issued: t0 + int64(len(order))}}
		for _, e := range endorsers {
			m.cert.EndorseMember(ms[e].file.ID(), ms[e].net)
		}
		ms[name] = m
		order = append(order, name)
		return m
	}
	build := func(gone ...string) *Graph {
		g := map[string]bool{}
		for _, x := range gone {
			g[x] = true
		}
		var list []NetMember
		for _, name := range order {
			list = append(list, NetMember{Cert: ms[name].cert, Gone: g[name]})
		}
		return BuildNetwork(ms["A"].file.ID(), list, t0)
	}
	state := func(g *Graph, name string) State {
		st, _ := g.State(ms[name].file.ID(), t0)
		return st
	}
	newMember("A")
	newMember("B", "A")
	newMember("C", "A")
	// B and C both have A's endorsement alone: B, issued first, enters
	// with it, C then needs the threshold of two.
	first, second := "B", "C"
	g := build()
	if state(g, first) != Valid || state(g, second) != ToConfirm || g.Threshold() != 2 {
		t.Fatalf("%s %v, %s %v, threshold %d", first, state(g, first), second, state(g, second), g.Threshold())
	}
	sc := ms[second]
	if err := g.AddMemberEndorsement(sc.file.ID(), Endorsement{Signer: ms[first].file.ID(),
		Sig: ms[first].net.Sign(MemberMsg(sc.cert.Member, sc.cert.NetKey, sc.cert.Issued))}); err != nil {
		t.Fatal(err)
	}
	if state(g, second) != Valid {
		t.Fatalf("%s confirmed by %s: %v", second, first, state(g, second))
	}
	sc.cert.EndorseMember(ms[first].file.ID(), ms[first].net)

	inv, key, err := NewInvite(ms["A"].file.ID(), ms["A"].net)
	if err != nil {
		t.Fatal(err)
	}
	r := newMember("R")
	r.cert.EndorseByInvite(ms["A"].file.ID(), inv, key)
	r.cert.EndorseMember(ms["B"].file.ID(), ms["B"].net)
	h1 := newMember("H1", "C")
	h2 := newMember("H2")
	inv2, key2, _ := NewInvite(h1.file.ID(), h1.net)
	h2.cert.EndorseByInvite(h1.file.ID(), inv2, key2)
	h2.cert.EndorseMember(ms["C"].file.ID(), ms["C"].net)
	g = build()
	if state(g, "R") != Valid {
		t.Fatalf("R by A's invitation and B: %v", state(g, "R"))
	}
	if state(g, "H1") != ToConfirm || state(g, "H2") != ToConfirm {
		t.Fatalf("H1 %v, H2 %v: an invitation of a member to confirm let someone in", state(g, "H1"), state(g, "H2"))
	}
	forged := newMember("F")
	order = order[:len(order)-1]
	forged.cert.EndorseByInvite(ms["B"].file.ID(), inv, key)
	if err := build().AddMember(forged.cert, t0); err != ErrBadSignature {
		t.Fatalf("an invitation of A presented as B's: %v", err)
	}

	if g.Threshold() != 3 {
		t.Fatalf("6 members: threshold %d, want 3", g.Threshold())
	}
	if g := build("A", "B"); g.Threshold() != 3 || state(g, "A") != Revoked || state(g, "C") != Valid {
		t.Fatalf("after A and B left: threshold %d, A %v, C %v", g.Threshold(), state(g, "A"), state(g, "C"))
	}
}

// TestBuildNetworkOrderFree: the state of every member depends only on
// the endorsements, never on the order the holder learned of them: two
// holders with the same records in different orders see the same states;
// a member endorsed only by members that entered after it under the old
// order rule still enters once they are valid.
func TestBuildNetworkOrderFree(t *testing.T) {
	type member struct {
		file *DeviceKey
		net  *HybridSigner
		cert MemberCert
	}
	ms := map[string]*member{}
	names := []string{"F", "A", "B", "C", "D", "X"}
	for _, n := range names {
		f := mustDevice(t)
		k, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		ms[n] = &member{file: f, net: k, cert: MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: t0}}
	}
	endorse := func(target string, by ...string) {
		for _, b := range by {
			ms[target].cert.EndorseMember(ms[b].file.ID(), ms[b].net)
		}
	}
	endorse("A", "F")
	endorse("B", "F", "A")
	endorse("C", "B", "D")
	endorse("D", "A", "B")
	endorse("X", "C")
	build := func(order []string) map[string]State {
		var list []NetMember
		for _, n := range order {
			list = append(list, NetMember{Cert: ms[n].cert})
		}
		g := BuildNetwork(ms["F"].file.ID(), list, t0)
		out := map[string]State{}
		for _, n := range names {
			out[n], _ = g.State(ms[n].file.ID(), t0)
		}
		return out
	}
	want := build([]string{"F", "A", "B", "C", "D", "X"})
	if want["F"] != Valid || want["X"] != ToConfirm {
		t.Fatalf("founder %v, member endorsed by one: %v", want["F"], want["X"])
	}
	for _, order := range [][]string{
		{"X", "C", "D", "B", "A", "F"},
		{"C", "F", "X", "D", "A", "B"},
		{"D", "B", "F", "A", "X", "C"},
	} {
		got := build(order)
		for n, st := range want {
			if got[n] != st {
				t.Fatalf("order %v: %s %v, other order %v", order, n, got[n], st)
			}
		}
	}
}

// TestBuildNetworkIssuedOrder: among members that can enter, the one
// issued first enters first, whatever their IDs: a device born later
// from a backup of the founder (one endorsement, through the invitation)
// never takes the place of the device the founder confirmed first, which
// would leave that one and the next to confirm.
func TestBuildNetworkIssuedOrder(t *testing.T) {
	newM := func(issued int64) (*DeviceKey, *HybridSigner, MemberCert) {
		f := mustDevice(t)
		k, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		return f, k, MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: issued}
	}
	af, an, ac := newM(t0)
	bf, bn, bc := newM(t0 + 1)
	bc.EndorseMember(af.ID(), an)
	cf, _, cc := newM(t0 + 2)
	cc.EndorseMember(af.ID(), an)
	cc.EndorseMember(bf.ID(), bn)
	inv, key, err := NewInvite(af.ID(), an)
	if err != nil {
		t.Fatal(err)
	}
	rf, _, rc := newM(t0 + 3)
	rc.EndorseByInvite(af.ID(), inv, key)
	g := BuildNetwork(af.ID(), []NetMember{{Cert: rc}, {Cert: cc}, {Cert: bc}, {Cert: ac}}, t0)
	for name, id := range map[string]KeyID{"B": bf.ID(), "C": cf.ID()} {
		if st, _ := g.State(id, t0); st != Valid {
			t.Fatalf("%s %v", name, st)
		}
	}
	if st, _ := g.State(rf.ID(), t0); st != ToConfirm {
		t.Fatalf("R, by the invitation alone with three valid: %v", st)
	}
}

// TestBuildNetworkOrphanInvite: the invitation of a member that left
// the network is no vote; when every other member left, the one left
// confirms alone.
func TestBuildNetworkOrphanInvite(t *testing.T) {
	newM := func(issued int64) (*DeviceKey, *HybridSigner, MemberCert) {
		f := mustDevice(t)
		k, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		return f, k, MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: issued}
	}
	af, an, ac := newM(t0)
	bf, bn, bc := newM(t0 + 1)
	bc.EndorseMember(af.ID(), an)
	cf, cn, cc := newM(t0 + 2)
	cc.EndorseMember(af.ID(), an)
	cc.EndorseMember(bf.ID(), bn)
	inv, key, _ := NewInvite(af.ID(), an)
	rf, _, rc := newM(t0 + 3)
	rc.EndorseByInvite(af.ID(), inv, key)
	state := func(members ...NetMember) State {
		g := BuildNetwork(af.ID(), members, t0)
		st, _ := g.State(rf.ID(), t0)
		return st
	}
	gone := []NetMember{{Cert: ac, Gone: true}, {Cert: bc, Gone: true}, {Cert: cc}}
	if st := state(append(gone, NetMember{Cert: rc})...); st != ToConfirm {
		t.Fatalf("by the invitation of A, who left: %v", st)
	}
	rc.EndorseMember(cf.ID(), cn)
	if st := state(append(gone, NetMember{Cert: rc})...); st != Valid {
		t.Fatalf("confirmed by C, the only member left: %v", st)
	}
	if st := state(NetMember{Cert: ac}, NetMember{Cert: bc, Gone: true}, NetMember{Cert: cc}, NetMember{Cert: rc}); st != Valid {
		t.Fatalf("A still there, its invitation and C: %v", st)
	}
}

// TestBuildNetworkSeizedLineage: a member removed as seized from a
// time keeps its confirmations only for the members the order lists; a
// member it confirmed later goes back to confirm.
func TestBuildNetworkSeizedLineage(t *testing.T) {
	newM := func(issued int64) (*DeviceKey, *HybridSigner, MemberCert) {
		f := mustDevice(t)
		k, err := GenerateHybridSigner()
		if err != nil {
			t.Fatal(err)
		}
		return f, k, MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: issued}
	}
	af, an, ac := newM(t0)
	bf, bn, bc := newM(t0 + 1)
	bc.EndorseMember(af.ID(), an)
	cf, cn, cc := newM(t0 + 2)
	cc.EndorseMember(af.ID(), an)
	cc.EndorseMember(bf.ID(), bn)
	xf, _, xc := newM(t0 + 3)
	xc.EndorseMember(bf.ID(), bn)
	xc.EndorseMember(cf.ID(), cn)
	state := func(legit []KeyID) State {
		g := BuildNetwork(af.ID(), []NetMember{{Cert: ac}, {Cert: bc, Gone: true, Legit: legit}, {Cert: cc}, {Cert: xc}}, t0)
		st, _ := g.State(xf.ID(), t0)
		return st
	}
	if st := state(nil); st != Valid {
		t.Fatalf("B left without a seizure: %v", st)
	}
	if st := state([]KeyID{af.ID(), cf.ID()}); st != ToConfirm {
		t.Fatalf("B seized before X entered: %v", st)
	}
	if st := state([]KeyID{af.ID(), cf.ID(), xf.ID()}); st != Valid {
		t.Fatalf("X listed as legitimate: %v", st)
	}
}

// Decisions 59, 63: only the device holding the private key shows the
// right code; codes expire, run out, and do not work for another device.
func TestConfirmationCode(t *testing.T) {
	dev := mustDevice(t)
	ch, sealed, err := NewChallenge(dev.Public(), t0)
	if err != nil {
		t.Fatal(err)
	}
	code, err := OpenChallenge(dev, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != CodeLength {
		t.Fatalf("code length %d", len(code))
	}
	if _, err := OpenChallenge(mustDevice(t), sealed); err == nil {
		t.Fatal("another device opened the challenge")
	}
	ok, err := ch.Check(" "+code[:4]+" "+code[4:], t0+10)
	if !ok || err != nil {
		t.Fatalf("right code rejected: %v", err)
	}
	other := mustDevice(t)
	ch2, sealed2, _ := NewChallenge(other.Public(), t0)
	otherCode, _ := OpenChallenge(other, sealed2)
	if ok, _ := ch.Check(otherCode, t0+10); ok {
		t.Fatal("code of another device accepted")
	}
	if ok, err := ch2.Check(otherCode, t0+ChallengeLifetime+1); ok || err != ErrChallengeExpired {
		t.Fatalf("expired challenge: %v %v", ok, err)
	}
	ch3, _, _ := NewChallenge(dev.Public(), t0)
	for i := 0; i < ChallengeAttempts-1; i++ {
		if ok, err := ch3.Check("AAAAAAAA", t0); ok || err != nil {
			t.Fatalf("attempt %d: %v %v", i, ok, err)
		}
	}
	if _, err := ch3.Check("AAAAAAAA", t0); err != ErrChallengeExhausted {
		t.Fatalf("after the last attempt: %v", err)
	}
}

// Decisions 64, 70: an item is new until this sibling has decided it.
func TestDecisions(t *testing.T) {
	d := Decisions{}
	var item KeyID
	item[0] = 1
	if !d.IsNew(item) {
		t.Fatal("unknown item not new")
	}
	d[item] = Received
	if !d.IsNew(item) {
		t.Fatal("received but undecided item not new")
	}
	d.Decide(item)
	if d.IsNew(item) {
		t.Fatal("decided item still new")
	}
}

func TestFingerprint(t *testing.T) {
	k := mustDevice(t)
	f := Fingerprint(k.Public())
	if len(f) != 44 || f[8] != ' ' {
		t.Fatalf("fingerprint %q", f)
	}
	if f != Fingerprint(k.Public()) {
		t.Fatal("fingerprint not stable")
	}
	if f == Fingerprint(mustDevice(t).Public()) {
		t.Fatal("two devices with the same fingerprint")
	}
}

// Paragraph 94: five devices, D and E broken, A seized: B and C have 2
// endorsements out of 3, so their substitution waits for the out-of-band
// verification, and the new root restarts with S = 2.
func TestFiveDevicesTwoBroken(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.add(t, "D", t0, "A", "B")
	id.add(t, "E", t0, "A", "B")
	up := NewThresholdChange(id.root, 3, 1)
	for _, n := range []string{"A", "B"} {
		up.Endorse(id.keys[n].ID(), id.keys[n].Signer())
	}
	if err := id.g.ApplyThresholdChange(up, t0); err != nil {
		t.Fatal(err)
	}
	id.remove(t, "A", "B")
	id.remove(t, "A", "C")
	if st := id.state(t, "A", t0); st != Contested {
		t.Fatalf("A with 2 requests out of 3: %v", st)
	}
	s := NewRootSubstitution(id.root, mustRoot(t, 70), testIdentity, []DevicePub{id.keys["B"].Public(), id.keys["C"].Public()}, t0)
	s.Endorse(id.keys["B"])
	s.Endorse(id.keys["C"])
	if v := s.Check(id.g, t0); v != Pending {
		t.Fatalf("substitution with 2 of 3: %v", v)
	}
	if s.Threshold != 2 {
		t.Fatalf("new threshold %d", s.Threshold)
	}
}

// A device to confirm cannot add its signature to a removal.
func TestToConfirmDeviceCannotRemove(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.add(t, "H", t0, "A")
	id.remove(t, "C", "A")
	id.remove(t, "C", "H")
	if st := id.state(t, "C", t0); st != Contested {
		t.Fatalf("C removed with the help of a device to confirm: %v", st)
	}
}

func TestGraphPersistence(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.add(t, "H", t0, "A")
	id.remove(t, "A", "B")
	if err := id.g.ConfirmOutOfBand(id.keys["H"].ID()); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddRenewal(NewRenewal(id.root.ID(), id.keys["B"], t0, t0+1000), t0); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddDeclaration(NewDeclaration(id.root.ID(), id.keys["A"].ID(), t0, nil, id.keys["B"])); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(id.g)
	if err != nil {
		t.Fatal(err)
	}
	var g2 Graph
	if err := json.Unmarshal(raw, &g2); err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{t0, t0 + 2000, t0 + MaxRenewal + 10} {
		a, b := id.g.States(now), g2.States(now)
		for k, v := range a {
			if b[k] != v {
				t.Fatalf("at %d: %s %v, reloaded %v", now, k, v, b[k])
			}
		}
	}
	if g2.Threshold() != 2 || g2.Root().ID() != id.root.ID() {
		t.Fatal("threshold or root lost")
	}
	if _, ok := g2.LastRenewal(id.keys["B"].ID()); !ok {
		t.Fatal("renewal lost")
	}
	// The reloaded graph keeps checking new entries.
	k := mustDevice(t)
	c := IssueCert(id.root, k.Public(), t0)
	c.Endorse(id.keys["B"])
	c.Endorse(id.keys["C"])
	if err := g2.AddDevice(c, t0); err != nil {
		t.Fatal(err)
	}
	if st, _ := g2.State(k.ID(), t0); st != Valid {
		t.Fatalf("device added after reload: %v", st)
	}
}

// TestWithdrawalNotUndoneByReplay: a withdrawn request replayed does not
// count again; a later request of the same signer does. News carries
// every item to another holder, which reaches the same state.
func TestWithdrawalNotUndoneByReplay(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	old := NewRemovalRequest(id.root.ID(), id.keys["A"].ID(), Seized, id.keys["B"], t0)
	if err := id.g.AddRemoval(old); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddWithdrawal(NewWithdrawal(id.root.ID(), id.keys["A"].ID(), id.keys["B"], t0+1)); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddRemoval(old); err != ErrDuplicate {
		t.Fatalf("withdrawn request replayed: %v", err)
	}
	if st := id.state(t, "A", t0); st != Valid {
		t.Fatalf("A after the replay: %v", st)
	}
	again := NewRemovalRequest(id.root.ID(), id.keys["A"].ID(), Seized, id.keys["B"], t0+2)
	if err := id.g.AddRemoval(again); err != nil {
		t.Fatal(err)
	}
	if err := id.g.AddRemoval(NewRemovalRequest(id.root.ID(), id.keys["A"].ID(), Seized, id.keys["C"], t0+2)); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "A", t0); st != Revoked {
		t.Fatalf("A with S requests: %v", st)
	}
	other := id.g.Clone()
	other.removals = map[KeyID]map[KeyID]RemovalRequest{}
	other.withdrawals = map[KeyID]map[KeyID]Withdrawal{}
	if !other.ApplyNews(id.g.News()) {
		t.Fatal("news changed nothing")
	}
	if st, _ := other.State(id.keys["A"].ID(), t0); st != Revoked {
		t.Fatalf("A on the other holder: %v", st)
	}
	if other.ApplyNews(id.g.News()) {
		t.Fatal("the same news applied twice")
	}
}

// testIdentity is the identity keys a test substitution carries.
var testIdentity = CardLegacy{Identity: make([]byte, 32)}

// TestGraphDanger: a device to confirm puts the identity in danger until
// it is confirmed; a contested device only once it renews after the
// request against it.
func TestGraphDanger(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	if id.g.Danger(t0) {
		t.Fatal("valid devices in danger")
	}
	id.add(t, "H", t0, "A")
	if !id.g.Danger(t0) {
		t.Fatal("device to confirm not in danger")
	}
	if err := id.g.ConfirmOutOfBand(id.keys["H"].ID()); err != nil {
		t.Fatal(err)
	}
	if id.g.Danger(t0) {
		t.Fatal("confirmed device still in danger")
	}
	id.remove(t, "B", "A")
	if st := id.state(t, "B", t0); st != Contested || id.g.Danger(t0) {
		t.Fatalf("contested device that did not speak: %v, danger %v", st, id.g.Danger(t0))
	}
	if err := id.g.AddRenewal(NewRenewal(id.root.ID(), id.keys["B"], t0+10, t0+10+MaxRenewal), t0+10); err != nil {
		t.Fatal(err)
	}
	if !id.g.Danger(t0 + 10) {
		t.Fatal("contested device that spoke not in danger")
	}
}

// TestThresholdChangeCollectsEndorsements: with five devices and S = 3,
// two dismissed devices are removed; the lower threshold, signed by the
// root, waits with one endorsement, merges the endorsements of other
// copies and applies with three.
func TestThresholdChangeCollectsEndorsements(t *testing.T) {
	id := newIdentity(t, 3)
	for _, n := range []string{"A", "B", "C", "D", "E"} {
		id.add(t, n, t0)
		if err := id.g.ConfirmOutOfBand(id.keys[n].ID()); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"D", "E"} {
		for _, signer := range []string{"A", "B", "C"} {
			r := NewRemovalRequest(id.root.ID(), id.keys[target].ID(), Dismissed, id.keys[signer], t0)
			if err := id.g.AddRemoval(r); err != nil {
				t.Fatal(err)
			}
		}
		if st := id.state(t, target, t0); st != Revoked {
			t.Fatalf("%s after three requests: %v", target, st)
		}
	}
	if id.g.Threshold() != 3 {
		t.Fatalf("threshold %d", id.g.Threshold())
	}
	c := NewThresholdChange(id.root, 2, 1)
	a := c
	a.Endorse(id.keys["A"].ID(), id.keys["A"].signer)
	if !id.g.AddThresholdChange(a, t0) {
		t.Fatal("change with one endorsement not kept")
	}
	if _, ok := id.g.PendingThreshold(); !ok || id.g.Threshold() != 3 {
		t.Fatal("change applied with one endorsement")
	}
	bc := c
	bc.Endorse(id.keys["B"].ID(), id.keys["B"].signer)
	bc.Endorse(id.keys["C"].ID(), id.keys["C"].signer)
	if !id.g.ApplyNews(News{Threshold: &bc}) {
		t.Fatal("endorsements of another copy not merged")
	}
	if _, ok := id.g.PendingThreshold(); ok || id.g.Threshold() != 2 {
		t.Fatalf("change not applied with three endorsements: %d", id.g.Threshold())
	}
	low := NewThresholdChange(id.root, 1, 2)
	if id.g.AddThresholdChange(low, t0) {
		t.Fatal("threshold below the value for the devices known accepted")
	}
}

// TestConfirmations: a device to confirm tells who confirmed it, how
// many confirmations it needs, and which valid devices can still
// confirm it.
func TestConfirmations(t *testing.T) {
	id := newIdentity(t, 2)
	a := id.add(t, "A", t0)
	b := id.add(t, "B", t0, "A")
	c := id.add(t, "C", t0, "A")
	by, required, missing := id.g.Confirmations(c, t0)
	if len(by) != 1 || by[0] != a || required != 2 {
		t.Fatalf("confirmed by %v out of %d, want A out of 2", by, required)
	}
	if len(missing) != 1 || missing[0] != b {
		t.Fatalf("missing %v, want B", missing)
	}
	if _, req, _ := id.g.Confirmations(KeyID{}, t0); req != 0 {
		t.Fatal("unknown device must report nothing")
	}
}

// TestBuildNetworkNoFounder: with the zero KeyID as founder no member is
// valid alone, not even a lone one (a restored file waiting for its
// network).
func TestBuildNetworkNoFounder(t *testing.T) {
	const t0 = 1_700_000_000
	f := mustDevice(t)
	k, err := GenerateHybridSigner()
	if err != nil {
		t.Fatal(err)
	}
	g := BuildNetwork(KeyID{}, []NetMember{{Cert: MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: t0}}}, t0)
	if st, _ := g.State(f.ID(), t0); st != ToConfirm {
		t.Fatalf("lone member without a founder: %v", st)
	}
	g = BuildNetwork(f.ID(), []NetMember{{Cert: MemberCert{Member: f.Public(), NetKey: k.Public(), Issued: t0}}}, t0)
	if st, _ := g.State(f.ID(), t0); st != Valid {
		t.Fatalf("founder: %v", st)
	}
}
