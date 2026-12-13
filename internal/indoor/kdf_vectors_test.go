package indoor

import (
	"encoding/hex"
	"testing"
)

// TestKDFVectors pins the indoor session key to the output it gives on
// fixed inputs.
func TestKDFVectors(t *testing.T) {
	in := func(start byte) []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = start + byte(i)
		}
		return b
	}
	key, err := DeriveSessionKey(in(1), in(2), in(3), in(4), in(5))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key); got != "f9354f07a27cd2486ec2122b9720cca3e8c8388aa106ca6aa6384a68fb28d99d" {
		t.Errorf("session key changed: %q", got)
	}
}
