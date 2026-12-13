package shared

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// fill returns n bytes counting up from start.
func fill(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// kdfVectors returns every HKDF derivation of this package on fixed
// inputs, hex encoded, keyed by derivation.
func kdfVectors(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	sk, err := DeriveSessionKey(fill(1, 32), fill(2, 32), fill(3, 32), fill(4, 32), fill(5, 32), fill(6, 32))
	if err != nil {
		t.Fatal(err)
	}
	out["session"] = hex.EncodeToString(sk)
	ck, err := hybridECIESChannelKey(fill(7, 32), fill(8, 32), fill(9, 32), fill(10, 32))
	if err != nil {
		t.Fatal(err)
	}
	out["ecies"] = hex.EncodeToString(ck)
	out["chain"] = hex.EncodeToString(InitChainKey(fill(11, 32)))
	out["safety"] = SafetyCode(ed25519.PublicKey(fill(12, 32)), ed25519.PublicKey(fill(13, 32)))
	out["i2p_padding"] = hex.EncodeToString(i2pPadding(ed25519.PublicKey(fill(14, 32))))
	return out
}

// TestKDFVectors pins every HKDF derivation of this package to the output
// it gives on fixed inputs: keys, chains, the safety number and the I2P
// address derived from them never change with the HKDF implementation.
func TestKDFVectors(t *testing.T) {
	want := map[string]string{
		"session":     "499f3bc0a518ae54b69050297cd5b1936a21d3a4bf3917ed771b06e3ecd9245f",
		"ecies":       "cc8821c1fd3912b16d59c5c1b5cf173b6f35f9c085ff35e25c170a9606d938c0",
		"chain":       "a11de9de744af815627a7d9cbe4670a3246e07a96f3b47ded043a25356185b6e",
		"safety":      "XBZz3DFL MsZc2xDu 7tyZtIpZ N7InkgoI cyk08qWd",
		"i2p_padding": "b9fae58574c6f9cc4526101866a441cf16609947fe6bccd184181ef104da0b1b90b03b5026add0c9be4c847aab549130e1e96269ba4c60795039a00379f83cd652c6e9b2ab31a4d9f7e36dc4a1841e94773c1d7a46cc0f382bec6866a1e20e01a1804d36ec32d86279b948360f19bd5a0840c4fcc11533a1a8efb6014f28b0a13c87d87dd0b6f27d778c09ea9b964bed2fa44b394f1fe271ea8cb974c8d24a1be8b9e5d282fa1e8a06c8dcd2f72396a1e9448b7140dabe68c636e2dd5041287f8ecf21534d0f309d7bc82a9f654628bb1c12500157d0d569f22fb23a6d3042151d9efaf62e3a82b178bccc4726ad29d5e0627b57f023bc70073e140282057faa316cafda4a3681261a90283c0e6b6d83a819643fb2115c1ee313935d58f6e26dd7052af4d1d67086c39306ba71689e27eeac007d0891a7698a6edf034d800914",
	}
	got := kdfVectors(t)
	if len(got) != len(want) {
		t.Fatalf("%d derivations, want %d", len(got), len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s changed: %q", k, got[k])
		}
	}
}
