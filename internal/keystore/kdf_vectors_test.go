package keystore

import (
	"encoding/hex"
	"testing"
)

// TestKDFVectors pins the backup key to the output it gives on a fixed
// seed: a backup made before stays readable.
func TestKDFVectors(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	key, err := backupKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key); got != "1aeb4f534d0f08f488b71783ed68c636e0e65644ca204bd4c7d7d1db6c9a2af9" {
		t.Errorf("backup key changed: %q", got)
	}
}
