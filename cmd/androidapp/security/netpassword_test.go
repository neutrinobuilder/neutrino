package security

import (
	"errors"
	"testing"

	"neutrino/internal/keystore"
)

// TestChangeNetPassword: a wrong current password changes nothing; the
// right one makes the new password the device network password.
func TestChangeNetPassword(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if err := ChangeNetPassword(st, "wrong", "new-net-pw"); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("wrong current password: err = %v, want ErrNetPassword", err)
	}
	if err := ChangeNetPassword(st, "test-network-password", "new-net-pw"); err != nil {
		t.Fatalf("ChangeNetPassword: %v", err)
	}
	if err := st.Session.CheckNetPassword("new-net-pw"); err != nil {
		t.Fatalf("new password does not open the network key: %v", err)
	}
	if err := st.Session.CheckNetPassword("test-network-password"); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("old password still opens the network key: %v", err)
	}
}
