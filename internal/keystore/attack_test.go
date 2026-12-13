package keystore

import (
	"testing"

	"neutrino/internal/keymodel"
	"neutrino/internal/transport"
)

// claimedMember returns ks's device as a host shows it in a room,
// declared as identity's.
func claimedMember(t *testing.T, ks *Keystore, identity []byte) keymodel.Member {
	t.Helper()
	m := ownMember(t, ks)
	m.Legacy.Identity = identity
	return m
}

// TestAttackHostShowsFakeDevice: a malicious host shows, for alice's
// contact bob, a device of another identity labelled with bob's key, or
// a device of bob's own root not confirmed by bob's devices (born from
// the 24 words alone): alice accepts neither, only bob's real device.
func TestAttackHostShowsFakeDevice(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	mallory, _ := New("mallory")
	words, _ := bob.Mnemonic()
	bobWords, err := ImportFromMnemonic(words, "bob")
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*Keystore{alice, bob, mallory, bobWords} {
		ks.SetNetKind(transport.KindTor)
	}
	befriend(t, alice, bob)
	bobPub := bob.IdentityPubKey()
	if !alice.VerifyMember(bobPub, claimedMember(t, bob, bobPub)) {
		t.Fatal("bob's real device refused")
	}
	if alice.VerifyMember(bobPub, claimedMember(t, mallory, bobPub)) {
		t.Fatal("a device of another identity accepted as bob's")
	}
	if alice.VerifyMember(bobPub, claimedMember(t, bobWords, bobPub)) {
		t.Fatal("a device of bob's root not confirmed by bob's devices accepted")
	}
}

// TestAttackBackupInheritsNoTrust: whoever restores from the 24 words
// and the backup file, legitimate or a thief, inherits no out-of-band
// verification of the contacts: every contact is to verify again.
func TestAttackBackupInheritsNoTrust(t *testing.T) {
	a1, _ := New("alice")
	bob, _ := New("bob")
	for _, ks := range []*Keystore{a1, bob} {
		ks.SetNetKind(transport.KindTor)
	}
	befriend(t, a1, bob)
	a1.Contacts[0].Verified = true
	words, _ := a1.Mnemonic()
	data, err := a1.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(a2.Contacts) != 1 {
		t.Fatalf("restored contacts: %d", len(a2.Contacts))
	}
	if a2.Contacts[0].Verified {
		t.Fatal("the restored device inherited the out-of-band verification")
	}
}
