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
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/transport"
)

// rootChanges collects the substitutions of a contact's root ks reports.
func rootChanges(ks *Keystore) chan ContactRootChange {
	ch := make(chan ContactRootChange, 8)
	ks.OnContactRoot = func(c ContactRootChange) { ch <- c }
	return ch
}

func waitChange(t *testing.T, ch chan ContactRootChange) ContactRootChange {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no change of the contact's root reported")
	}
	return ContactRootChange{}
}

// TestRootSubstitution: A replaces the identity's root, with B and C in
// use; bob, a contact, keeps it waiting with A's endorsement alone (1 of
// the 2 the old graph asks) and applies it once B, which adopted the new
// root, endorses it too: bob moves to the new identity key and root, and
// the new words restore the new root. Before A receives bob's
// confirmation its knocks under the old root still reach bob, who is
// told again to confirm; after it, A's knocks under the new root reach
// bob, who drops the old root.
func TestRootSubstitution(t *testing.T) {
	ds := devicesOf(t, 3)
	a, b, c := ds[0], ds[1], ds[2]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	for _, d := range []*Keystore{b, c} {
		cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
		d.AddContact(cb)
	}
	probe(t, a, bob)
	probe(t, b, bob)
	probe(t, c, bob)
	changes := rootChanges(bob)
	oldPub := append([]byte(nil), a.IdentityPubKey()...)

	bDev, _ := b.ModelDevice()
	cDev, _ := c.ModelDevice()
	seed, words, err := NewRootWords()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.StartRootSubstitution(seed, []keymodel.KeyID{bDev.ID(), cDev.ID()}); err != nil {
		t.Fatal(err)
	}
	if err := a.StartRootSubstitution(seed, nil); err == nil {
		t.Fatal("a second substitution started while one is in progress")
	}
	newRoot, _ := keymodel.RootFromSeed(seed)
	if r, _ := a.openRootLocked("test"); r.ID() != newRoot.ID() {
		t.Fatal("A is not on the new root")
	}
	probe(t, a, bob)
	if ch := waitChange(t, changes); !ch.Pending {
		t.Fatalf("applied with A's endorsement alone: %+v", ch)
	}
	if ct, ok := bob.GetContactByPub(oldPub); !ok || len(ct.ModelSubstitutions) != 1 {
		t.Fatal("the substitution is not waiting on bob")
	}

	rot := RootRotation{NewIdentityKey: a.IdentityKey.bytes(), NewMLKEMKey: a.MLKEMKey.bytes(), NewMLDSAKey: a.MLDSAKey.bytes(), Substitution: a.ModelSubstitution}
	if err := b.AdoptRootRotation(rot); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.RootSubstitutionToConfirm(); !ok {
		t.Fatal("B has nothing to confirm")
	}
	if err := b.CosignRootSubstitution(); err != nil {
		t.Fatal(err)
	}
	probe(t, b, bob)
	ch := waitChange(t, changes)
	if ch.Pending || !bytes.Equal(ch.OldPub, oldPub) || !bytes.Equal(ch.NewPub, a.IdentityPubKey()) {
		t.Fatalf("bob's change: %+v", ch)
	}
	ct, ok := bob.GetContactByPub(a.IdentityPubKey())
	if !ok || ct.ModelRoot == nil || ct.ModelRoot.ID() != newRoot.ID() || len(ct.ModelSubstitutions) != 0 {
		t.Fatal("bob is not on A's new root")
	}
	if st, _ := ct.ModelGraph.State(cDev.ID(), time.Now().Unix()); st != keymodel.Valid {
		t.Fatalf("C on bob's new graph: %v", st)
	}
	// Until A receives bob's confirmation it knocks under the old root:
	// bob still accepts it, and is told again to confirm.
	if ct.ModelOldRoot == nil || ct.ModelOldGraph == nil {
		t.Fatal("bob dropped A's old root on applying the substitution")
	}
	probe(t, a, bob)
	if ch := waitChange(t, changes); !ch.Again {
		t.Fatalf("a knock under the old root after applying: %+v, want a new confirmation", ch)
	}
	// Once bob confirms, A presents the new root to bob, who accepts it
	// and no longer accepts the old one.
	if !a.AckRootRotationContact(bob.IdentityPubKey()) {
		t.Fatal("bob was not pending on A")
	}
	probe(t, a, bob)
	if ct, _ := bob.GetContactByPub(a.IdentityPubKey()); ct.ModelOldRoot != nil || ct.ModelOldGraph != nil {
		t.Fatal("bob still accepts A's old root after a knock under the new one")
	}

	restored, err := ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := restored.openRootLocked("test"); r.ID() != newRoot.ID() || !bytes.Equal(restored.IdentityPubKey(), a.IdentityPubKey()) {
		t.Fatal("the new words do not restore the new root")
	}
}

// TestConcurrentSubstitutionsWaitForChoice: two substitutions of A's
// root, each with one endorsement, wait on bob; the out-of-band choice
// applies the one picked and drops the other.
func TestConcurrentSubstitutionsWaitForChoice(t *testing.T) {
	ds := devicesOf(t, 2)
	a, b := ds[0], ds[1]
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a, bob)
	cb, _ := ContactFromCard("bob", "", mustCard(t, bob), time.Now())
	b.AddContact(cb)
	probe(t, a, bob)
	probe(t, b, bob)
	changes := rootChanges(bob)
	oldPub := append([]byte(nil), a.IdentityPubKey()...)

	seedA, _, _ := NewRootWords()
	seedB, _, _ := NewRootWords()
	if err := a.StartRootSubstitution(seedA, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.StartRootSubstitution(seedB, nil); err != nil {
		t.Fatal(err)
	}
	probe(t, a, bob)
	waitChange(t, changes)
	probe(t, b, bob)
	waitChange(t, changes)
	subs := bob.ContactSubstitutions(oldPub)
	if len(subs) != 2 {
		t.Fatalf("waiting on bob: %d", len(subs))
	}
	var pick keymodel.KeyID
	for _, s := range subs {
		if bytes.Equal(s.Identity.Identity, b.IdentityPubKey()) {
			pick = s.ID()
		}
	}
	change, err := bob.ChooseContactSubstitution(oldPub, &pick)
	if err != nil || change == nil || !bytes.Equal(change.NewPub, b.IdentityPubKey()) {
		t.Fatalf("choice: %+v %v", change, err)
	}
	if len(bob.ContactSubstitutions(b.IdentityPubKey())) != 0 {
		t.Fatal("the other substitution is still waiting")
	}
}
