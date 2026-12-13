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
	"encoding/json"
	"sync"
	"testing"

	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// recordSecrets records every opening of a vault secret until the test
// ends.
func recordSecrets(t *testing.T) func() []string {
	var mu sync.Mutex
	var seen []string
	SecretAccess = func(secret, op string) {
		mu.Lock()
		seen = append(seen, secret+": "+op)
		mu.Unlock()
	}
	t.Cleanup(func() { SecretAccess = nil })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
}

// TestRootPrivateOnlyWhenNeeded: the public uses of the root (card,
// address, tags accepted) never open its private key once the public
// half is computed; the root's knock tag toward a device opens it once
// and is kept; the 24 words open it, and say so.
func TestRootPrivateOnlyWhenNeeded(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	for _, ks := range []*Keystore{alice, bob} {
		ks.SetNetKind(transport.KindI2P)
	}
	befriend(t, alice, bob)
	_ = alice.IdentityPubKey()
	taken := recordSecrets(t)
	for range 3 {
		mustCard(t, alice)
		_ = alice.IdentityPubKey()
		_ = alice.MLKEMPubBytes()
		_ = alice.IsOwnKnockTag([]byte("x"))
	}
	if got := taken(); len(got) != 0 {
		t.Fatalf("public uses opened %v", got)
	}
	for range 3 {
		if _, err := alice.SealKnockTo(bob.IdentityPubKey(), bob.OwnAddress(), shared.KnockPayload{Type: "probe_ping"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := taken(); len(got) != 1 || got[0] != "root private key: knock root tag" {
		t.Fatalf("three knocks toward one device opened %v", got)
	}
	if _, err := alice.Mnemonic(); err != nil {
		t.Fatal(err)
	}
	if got := taken(); len(got) != 1 || got[0] != "root private key: backup words" {
		t.Fatalf("the words opened %v", got)
	}
}

// TestRootSurvivesVault: the identity keys kept in the vault come back
// unchanged from a save and an unlock, with the same public halves.
func TestRootSurvivesVault(t *testing.T) {
	ks, _ := New("alice")
	words, _ := ks.Mnemonic()
	raw, err := json.Marshal(ks)
	if err != nil {
		t.Fatal(err)
	}
	back := &Keystore{}
	if err := json.Unmarshal(raw, back); err != nil {
		t.Fatal(err)
	}
	again, _ := back.Mnemonic()
	if !bytes.Equal(back.IdentityPubKey(), ks.IdentityPubKey()) || !bytes.Equal(back.MLDSAPubBytes(), ks.MLDSAPubBytes()) || len(again) != 24 || again[0] != words[0] {
		t.Fatal("the vault lost the identity keys")
	}
}

// TestPasswordsInVault: the session keeps its passwords in the vault and
// compares a candidate in constant time; every check opens them and
// says so; after a change the new password matches and the old one no
// longer does.
func TestPasswordsInVault(t *testing.T) {
	path := t.TempDir() + "/ks"
	real := &Keystore{Version: version, Username: "alice", Contacts: []Contact{}}
	duress := &Keystore{Version: version, Username: "alice-decoy", Contacts: []Contact{}}
	u, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	taken := recordSecrets(t)
	if !u.MatchesPasswordIdentity("real-secret") || u.MatchesPasswordIdentity("pf") || u.MatchesPasswordIdentity("") {
		t.Fatal("identity password check")
	}
	if !u.MatchesSessionPassword("pf") || u.MatchesSessionPassword("net-secret") {
		t.Fatal("session password check")
	}
	if got := taken(); len(got) != 5 || got[0] != "passwords: identity password check" || got[4] != "passwords: password reuse check" {
		t.Fatalf("openings %v", got)
	}
	if err := u.ChangePasswordIdentity("new-secret"); err != nil {
		t.Fatal(err)
	}
	if !u.MatchesPasswordIdentity("new-secret") || u.MatchesPasswordIdentity("real-secret") {
		t.Fatal("check after the change")
	}
}
