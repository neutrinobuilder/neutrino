package keymodel

import (
	"encoding/json"
	"testing"
)

// endorse adds, as a later endorsement, signer's endorsement of target.
func (id *identity) endorse(t *testing.T, target, signer string) error {
	t.Helper()
	c, ok := id.g.Cert(id.keys[target].ID())
	if !ok {
		t.Fatalf("%s unknown", target)
	}
	c.Endorse(id.keys[signer])
	return id.g.AddEndorsement(id.keys[target].ID(), c.Endorsements[len(c.Endorsements)-1])
}

// TestLaterSignerConfirms: a device the holder learned of after the
// device to confirm still confirms it.
func TestLaterSignerConfirms(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "P", t0, "A")
	id.add(t, "C", t0, "A", "B")
	if st := id.state(t, "P", t0); st != ToConfirm {
		t.Fatalf("P before C confirms it: %v", st)
	}
	if err := id.endorse(t, "P", "C"); err != nil {
		t.Fatalf("C's endorsement of P: %v", err)
	}
	if st := id.state(t, "P", t0); st != Valid {
		t.Fatalf("P after C confirms it: %v", st)
	}
}

// TestAttackMutualEndorsement: with one device stolen, the attacker
// certifies two devices of its own with the root, endorses both with the
// stolen device and has each endorse the other: neither enters.
func TestAttackMutualEndorsement(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.add(t, "N1", t0, "S")
	id.add(t, "N2", t0, "S", "N1")
	if err := id.endorse(t, "N1", "N2"); err != nil {
		t.Fatalf("N2's endorsement of N1: %v", err)
	}
	for _, n := range []string{"N1", "N2"} {
		if st := id.state(t, n, t0); st != ToConfirm {
			t.Fatalf("%s: %v, want to confirm", n, st)
		}
	}
	b, err := json.Marshal(id.g)
	if err != nil {
		t.Fatal(err)
	}
	var g Graph
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("stored graph with a later endorsement: %v", err)
	}
	for _, n := range []string{"N1", "N2"} {
		if st, _ := g.State(id.keys[n].ID(), t0); st != ToConfirm {
			t.Fatalf("%s after loading: %v, want to confirm", n, st)
		}
	}
}

// TestAttackSelfEndorsement: a device never endorses itself.
func TestAttackSelfEndorsement(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "N", t0, "A")
	if err := id.endorse(t, "N", "N"); err == nil {
		t.Fatal("a device endorsed itself")
	}
	if st := id.state(t, "N", t0); st != ToConfirm {
		t.Fatalf("N: %v", st)
	}
}

// TestAttackSeizedLaterEndorsementDecays: the confirmation a device
// gave, out of the holder's order, decays when the device is declared
// seized and the device it confirmed is not in the declared list.
func TestAttackSeizedLaterEndorsementDecays(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "C", t0, "A", "B")
	id.add(t, "P", t0, "B")
	id.add(t, "D", t0, "A", "B")
	if err := id.endorse(t, "P", "D"); err != nil {
		t.Fatal(err)
	}
	if st := id.state(t, "P", t0); st != Valid {
		t.Fatalf("P with B and D: %v", st)
	}
	id.remove(t, "D", "A")
	id.remove(t, "D", "B")
	legit := []KeyID{id.keys["A"].ID(), id.keys["B"].ID(), id.keys["C"].ID()}
	for _, s := range []string{"A", "B"} {
		d := NewDeclaration(id.root.ID(), id.keys["D"].ID(), t0, legit, id.keys[s])
		if err := id.g.AddDeclaration(d); err != nil {
			t.Fatal(err)
		}
	}
	if st := id.state(t, "P", t0); st != ToConfirm {
		t.Fatalf("P once D is declared seized: %v, want to confirm", st)
	}
}

// TestCardChainLaterEndorsement: a card whose chain lists a device
// before the device that confirmed it gives the holder that confirmation.
func TestCardChainLaterEndorsement(t *testing.T) {
	r := mustRoot(t, 9)
	keys := map[string]*DeviceKey{}
	certs := map[string]DeviceCert{}
	for _, n := range []string{"A", "B", "P", "C"} {
		keys[n] = mustDevice(t)
		certs[n] = IssueCert(r, keys[n].Public(), t0)
	}
	endorse := func(target string, by ...string) {
		c := certs[target]
		for _, s := range by {
			c.Endorse(keys[s])
		}
		certs[target] = c
	}
	endorse("B", "A")
	endorse("C", "A", "B")
	endorse("P", "A", "C")
	card := Card{Root: r.Public(), Chain: []DeviceCert{certs["A"], certs["B"], certs["P"], certs["C"]}, Shown: keys["A"].ID()}
	g, err := card.Graph(t0)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := g.State(keys["P"].ID(), t0); st != Valid {
		t.Fatalf("P confirmed by A and C, C later in the chain: %v", st)
	}
}

// TestAttackValidViewForged: a view of the valid devices changed by a
// sibling relaying it, or claimed for another device, does not verify.
func TestAttackValidViewForged(t *testing.T) {
	r := mustRoot(t, 5)
	a, s, n := mustDevice(t), mustDevice(t), mustDevice(t)
	v := NewValidView(r.Public().ID(), a, []KeyID{a.ID()}, t0)
	if !v.Verify(r.Public().ID(), a.Public()) {
		t.Fatal("genuine view rejected")
	}
	forged := v
	forged.Valid = append([]KeyID{n.ID()}, v.Valid...)
	if forged.Verify(r.Public().ID(), a.Public()) {
		t.Fatal("a view with a device added verifies")
	}
	if v.Verify(r.Public().ID(), s.Public()) {
		t.Fatal("a view verifies for another device")
	}
	if v.Verify(mustRoot(t, 6).Public().ID(), a.Public()) {
		t.Fatal("a view verifies for another identity")
	}
	own := NewValidView(r.Public().ID(), s, []KeyID{n.ID()}, t0)
	if own.Verify(r.Public().ID(), a.Public()) {
		t.Fatal("a view signed by the stolen device verifies as another's")
	}
}

// TestAttackBackdatedCertificate: the thief, holding the root, certifies
// a device of its own with a date before every real device: the date
// does not lower what it needs, it stays to confirm.
func TestAttackBackdatedCertificate(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.add(t, "N", t0-1_000_000, "S")
	if st := id.state(t, "N", t0); st != ToConfirm {
		t.Fatalf("backdated N: %v, want to confirm", st)
	}
}

// TestAttackEndorsementChain: three devices of the thief, each endorsed
// by the stolen device and by the thief's devices before it, never
// reach the threshold of devices valid without them.
func TestAttackEndorsementChain(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.add(t, "N1", t0, "S")
	id.add(t, "N2", t0, "S", "N1")
	id.add(t, "N3", t0, "S", "N1", "N2")
	for _, a := range []string{"N2", "N3"} {
		if err := id.endorse(t, "N1", a); err != nil {
			t.Fatal(err)
		}
	}
	if err := id.endorse(t, "N2", "N3"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"N1", "N2", "N3"} {
		if st := id.state(t, n, t0); st != ToConfirm {
			t.Fatalf("%s: %v, want to confirm", n, st)
		}
	}
}

// TestAttackLoneRemoval: the stolen device asks alone to remove an
// honest device: the honest device is only contested.
func TestAttackLoneRemoval(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.remove(t, "A", "S")
	if st := id.state(t, "A", t0); st != Contested {
		t.Fatalf("A after the stolen device's request: %v, want contested", st)
	}
}

// TestAttackRefusalDoesNotBlockRemoval: the stolen device refuses its own
// removal: the requests of the threshold of honest devices remove it all
// the same.
func TestAttackRefusalDoesNotBlockRemoval(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.remove(t, "S", "A")
	if err := id.g.AddRefusal(NewRefusal(id.root.ID(), id.keys["S"], t0+1)); err != nil {
		t.Fatal(err)
	}
	id.remove(t, "S", "B")
	if st := id.state(t, "S", t0+2); st != Revoked {
		t.Fatalf("S refusing its removal: %v, want revoked", st)
	}
}

// TestAttackLoneThresholdChange: the stolen device changes the threshold
// alone, to let its own devices in with fewer endorsements: refused.
func TestAttackLoneThresholdChange(t *testing.T) {
	id := newIdentity(t, 2)
	id.add(t, "A", t0)
	id.add(t, "B", t0, "A")
	id.add(t, "S", t0, "A", "B")
	id.add(t, "D", t0, "A", "B")
	id.add(t, "E", t0, "A", "B")
	low := NewThresholdChange(id.root, 2, id.g.ThresholdSeq()+1)
	low.Endorse(id.keys["S"].ID(), id.keys["S"].Signer())
	if err := id.g.ApplyThresholdChange(low, t0); err == nil {
		t.Fatal("a threshold change endorsed by one device was applied")
	}
}
