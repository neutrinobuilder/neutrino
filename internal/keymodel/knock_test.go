package keymodel

import (
	"bytes"
	"testing"
)

func TestKnockBetweenKnownDevices(t *testing.T) {
	alice := newIdentity(t, 2)
	alice.add(t, "A", t0)
	bob := mustDevice(t)
	ix := NewTagIndex(bob)
	if err := ix.AddDevice(alice.root.ID(), alice.keys["A"].Public()); err != nil {
		t.Fatal(err)
	}
	env, err := SealKnock(alice.keys["A"], nil, nil, KnockExtra{}, bob.Public(), []byte("hi"), t0)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ix.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Body, []byte("hi")) || k.Match.Owner != alice.root.ID() || k.Match.Device != alice.keys["A"].ID() || k.Match.ByRoot {
		t.Fatalf("opened %+v", k.Match)
	}
	// Another device of the same identity cannot use A's tag.
	other := mustDevice(t)
	env2, _ := SealKnock(other, nil, nil, KnockExtra{}, bob.Public(), []byte("x"), t0)
	if _, err := ix.Open(env2); err != ErrKnockTag {
		t.Fatalf("unknown device's tag: %v", err)
	}
	// A knock for bob cannot be replayed at another device of bob's.
	carol := mustDevice(t)
	ix2 := NewTagIndex(carol)
	ix2.AddDevice(alice.root.ID(), alice.keys["A"].Public())
	if _, err := ix2.Open(env); err == nil {
		t.Fatal("knock opened by a device it was not sealed to")
	}
}

func TestKnockByRootCarriesChain(t *testing.T) {
	alice := newIdentity(t, 2)
	alice.add(t, "A", t0)
	alice.add(t, "B", t0, "A")
	bob := mustDevice(t)
	ix := NewTagIndex(bob)
	if err := ix.AddRoot(alice.root.Public()); err != nil {
		t.Fatal(err)
	}
	ca, _ := alice.g.Cert(alice.keys["A"].ID())
	cb, _ := alice.g.Cert(alice.keys["B"].ID())
	r := NewRenewal(alice.root.ID(), alice.keys["B"], t0, t0+MaxRenewal)
	env, err := SealKnock(alice.keys["B"], []DeviceCert{ca, cb}, alice.root.KnockX25519(), KnockExtra{Renewal: &r}, bob.Public(), []byte("hello"), t0)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ix.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Match.ByRoot || k.Match.Device != alice.keys["B"].ID() || len(k.Chain) != 2 || k.Renewal == nil {
		t.Fatalf("opened %+v", k)
	}
	// The receiver builds alice's graph from the chain.
	g := NewGraph(alice.root.Public(), 2)
	for _, c := range k.Chain {
		if err := g.AddDevice(c, t0); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := g.State(k.From.ID(), t0); st != Valid {
		t.Fatalf("sender after the chain: %v", st)
	}
	// A root-tagged knock needs the sender's own certificate.
	if _, err := SealKnock(alice.keys["B"], []DeviceCert{ca}, alice.root.KnockX25519(), KnockExtra{}, bob.Public(), nil, t0); err != ErrKnockSender {
		t.Fatalf("chain without the sender: %v", err)
	}
	// A device holding another root's knock key is not accepted.
	mallory := newIdentity(t, 2)
	mallory.root = mustRoot(t, 9)
	mallory.g = NewGraph(mallory.root.Public(), 2)
	mallory.add(t, "M", t0)
	cm, _ := mallory.g.Cert(mallory.keys["M"].ID())
	env3, _ := SealKnock(mallory.keys["M"], []DeviceCert{cm}, mallory.root.KnockX25519(), KnockExtra{}, bob.Public(), nil, t0)
	if _, err := ix.Open(env3); err != ErrKnockTag {
		t.Fatalf("other root: %v", err)
	}
}

func TestCard(t *testing.T) {
	alice := newIdentity(t, 2)
	alice.add(t, "A", t0)
	alice.add(t, "B", t0, "A")
	alice.add(t, "C", t0, "A", "B")
	var chain []DeviceCert
	for _, id := range alice.g.Devices() {
		c, _ := alice.g.Cert(id)
		chain = append(chain, c)
	}
	s, err := Card{Root: alice.root.Public(), Chain: chain, Shown: alice.keys["C"].ID()}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	card, err := DecodeCard(s)
	if err != nil {
		t.Fatal(err)
	}
	if card.Device().ID() != alice.keys["C"].ID() {
		t.Fatal("showing device")
	}
	g, err := card.Graph(t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"A", "B", "C"} {
		if st, _ := g.State(alice.keys[n].ID(), t0); st != Valid {
			t.Fatalf("%s: %v", n, st)
		}
	}
	bad := chain[0]
	bad.Issued++
	s2, _ := Card{Root: alice.root.Public(), Chain: []DeviceCert{bad}, Shown: bad.Device.ID()}.Encode()
	if _, err := DecodeCard(s2); err == nil {
		t.Fatal("certificate with a broken root signature accepted")
	}
	if g.Clone() == g || g.Clone().Threshold() != g.Threshold() {
		t.Fatal("clone")
	}
}

// TestMember covers the credentials a host shows for a member: they
// decode with the device and its root, and a certificate the root did
// not sign, or of another root, is refused.
func TestMember(t *testing.T) {
	alice := newIdentity(t, 2)
	alice.add(t, "A", t0)
	alice.add(t, "B", t0, "A")
	cert, _ := alice.g.Cert(alice.keys["B"].ID())
	s, err := Member{Root: alice.root.Public(), Cert: cert}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeMember(s)
	if err != nil || m.Cert.Device.ID() != alice.keys["B"].ID() {
		t.Fatalf("member: %v", err)
	}
	bad := cert
	bad.Issued++
	s2, _ := Member{Root: alice.root.Public(), Cert: bad}.Encode()
	if _, err := DecodeMember(s2); err == nil {
		t.Fatal("certificate with a broken root signature accepted")
	}
	other := mustRoot(t, 8)
	s3, _ := Member{Root: other.Public(), Cert: cert}.Encode()
	if _, err := DecodeMember(s3); err == nil {
		t.Fatal("certificate of another root accepted")
	}
}
