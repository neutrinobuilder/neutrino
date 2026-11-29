package screens

import "testing"

func TestQROpticalDeriveKeyDeterministic(t *testing.T) {
	salt := []byte("same-salt-16byte")
	k1 := qrOpticalDeriveKey("password-for-test", salt)
	k2 := qrOpticalDeriveKey("password-for-test", salt)
	if string(k1) != string(k2) {
		t.Error("the same password and salt must always produce the same key")
	}
	if len(k1) != 32 {
		t.Errorf("key length = %d, want 32 bytes", len(k1))
	}
}

func TestQROpticalDeriveKeyDiffersOnPasswordOrSalt(t *testing.T) {
	salt := []byte("same-salt-16byte")
	base := qrOpticalDeriveKey("password-A", salt)
	diffPwd := qrOpticalDeriveKey("password-B", salt)
	if string(base) == string(diffPwd) {
		t.Error("different passwords must give different keys")
	}
	diffSalt := qrOpticalDeriveKey("password-A", []byte("a-different-salt"))
	if string(base) == string(diffSalt) {
		t.Error("different salts must give different keys")
	}
}
