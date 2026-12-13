package keymodel

import (
	"encoding/hex"
	"testing"
)

// TestKDFVectors pins the HKDF derivations of this package (the root from
// the seed of the 24 words, the device fingerprint) to the output they
// give on fixed inputs.
func TestKDFVectors(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	root, err := RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	id := root.Public().ID()
	dev := DevicePub{Sign: HybridPub{Ed: seed[:16], MLDSA: seed[16:]}, EncX: seed, EncKEM: seed[:8]}
	got := map[string]string{"root": hex.EncodeToString(id[:]), "fingerprint": Fingerprint(dev)}
	want := map[string]string{
		"root":        "fd0bdd598ba2fd5dff03dbd55228b5805ff9a27185066eea8c8d273b64804c7d",
		"fingerprint": "6ANaYrt2 WjfeEeSD PasTo6MY 4FSsVVJe T1SpSVga",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s changed: %q", k, got[k])
		}
	}
}
