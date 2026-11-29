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

package shared

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"testing"
)

// TestRelPromoteEncryptDecrypt: a promotion payload encrypted toward a
// member's session opens only with that session's keys.
func TestRelPromoteEncryptDecrypt(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	p := RelPromotePayload{Card: "card", Ts: "ts", Sig: "sig"}
	enc, err := EncryptRelPromote(priv.PublicKey(), dk.EncapsulationKey(), p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptRelPromote(priv, dk, enc)
	if err != nil || got != p {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := DecryptRelPromote(other, dk, enc); err == nil {
		t.Fatal("opened with another session key")
	}
}
