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
	"errors"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// revokedOn reports whether, in holder's graph of from's identity, from's
// device is revoked.
func revokedOn(t *testing.T, holder, from *Keystore) bool {
	t.Helper()
	c, ok := holder.GetContactByPub(from.IdentityPubKey())
	if !ok || c.ModelGraph == nil {
		t.Fatal("contact unknown")
	}
	me, _ := from.ModelDevice()
	st, _ := c.ModelGraph.State(me.ID(), time.Now().Unix())
	return st == keymodel.Revoked
}

// TestBuildPodSnapshot: the pod's knock is sealed to the contact's device
// and carries the device's revocation of itself: the contact keeps it in
// its graph, the sender is revoked there, and the knock itself is refused
// as coming from a device no longer valid.
func TestBuildPodSnapshot(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	for _, ks := range []*Keystore{alice, bob} {
		ks.SetNetKind(transport.KindTor)
	}
	befriend(t, alice, bob)

	snap := BuildPodSnapshot([]*Keystore{alice}, "127.0.0.1:9050", transport.KindTor, time.Hour)
	if len(snap.Targets) != 1 {
		t.Fatalf("Targets = %d, want 1", len(snap.Targets))
	}
	target := snap.Targets[0]
	if target.Address != bob.OwnAddress() {
		t.Errorf("Address = %q, want the contact's device address", target.Address)
	}
	if revokedOn(t, bob, alice) {
		t.Fatal("alice revoked before the knock")
	}
	_, changed, err := bob.OpenKnock([]byte(target.Knock))
	if !errors.Is(err, ErrKnockDevice) || !changed {
		t.Fatalf("pod knock: changed=%v err=%v", changed, err)
	}
	if !revokedOn(t, bob, alice) {
		t.Fatal("alice's device not revoked on bob")
	}
}

// TestBuildPodSnapshotSkipsContactsWithoutGraph: a contact with no graph
// gets no target.
func TestBuildPodSnapshotSkipsContactsWithoutGraph(t *testing.T) {
	ks, err := New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	other, _ := New("bob")
	ks.Contacts = append(ks.Contacts, Contact{Username: "bob", IdentityPub: other.IdentityPubKey()})
	snap := BuildPodSnapshot([]*Keystore{ks}, "", transport.KindTor, 0)
	if len(snap.Targets) != 0 {
		t.Fatalf("Targets = %d, want 0", len(snap.Targets))
	}
}

// TestBuildPodSnapshotPerContactDevice: a contact with two devices gets
// one target per device, each at that device's own address and sealed to
// that device.
func TestBuildPodSnapshotPerContactDevice(t *testing.T) {
	alice, _ := New("alice")
	bob1, _ := New("bob")
	words, _ := bob1.Mnemonic()
	data, err := bob1.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bob2, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*Keystore{alice, bob1, bob2} {
		ks.SetNetKind(transport.KindTor)
	}
	body, _ := bob2.SealKnockTo(bob2.IdentityPubKey(), bob1.OwnAddress(), shared.KnockPayload{Type: "device_sync"})
	if _, _, err := bob1.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
	bob1.EndorseDeviceRecord(bob2.OwnDeviceRecord())
	bob2.AppendKnownDevice(bob1.OwnDeviceRecord())
	bob2.EndorseDeviceRecord(bob1.OwnDeviceRecord())
	befriend(t, alice, bob1)
	ca, _ := ContactFromCard("alice", "", mustCard(t, alice), time.Now())
	bob2.AddContact(ca)
	body, _ = bob2.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "probe_ping"})
	if _, _, err := alice.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}

	bobs := map[string]*Keystore{bob1.OwnAddress(): bob1, bob2.OwnAddress(): bob2}
	snap := BuildPodSnapshot([]*Keystore{alice}, "127.0.0.1:9050", transport.KindTor, time.Hour)
	if len(snap.Targets) != 2 {
		t.Fatalf("Targets = %d, want 2", len(snap.Targets))
	}
	for _, target := range snap.Targets {
		b, ok := bobs[target.Address]
		if !ok {
			t.Fatalf("target at %q, want one of the contact's device addresses", target.Address)
		}
		if _, _, err := b.OpenKnock([]byte(target.Knock)); !errors.Is(err, ErrKnockDevice) {
			t.Fatalf("target at %q not sealed to that device: %v", target.Address, err)
		}
		if !revokedOn(t, b, alice) {
			t.Fatalf("alice not revoked on the device at %q", target.Address)
		}
		delete(bobs, target.Address)
	}
}
