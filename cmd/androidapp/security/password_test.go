package security

import "testing"

func TestChangePasswordWrongOldPassword(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	if err := ChangePassword(st, "wrong-password", "new-password-is-long"); err == nil {
		t.Fatal("expected an error with a wrong current password")
	}
	if _, ok := openTestSlot(t, st, "new-password-is-long"); ok {
		t.Error("the slot must not open with the new password after an error")
	}
	reloadTestIdentity(t, st, pwd)
}

func TestChangePasswordCollidingWithDecoyRejected(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	if err := ChangePassword(st, pwd, testDuressPassword); err == nil {
		t.Fatal("expected an error for a password already opening another slot")
	}
	reloadTestIdentity(t, st, pwd)
}

func TestChangePasswordSuccess(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	newPwd := "new-password-that-is-far-longer"

	if err := ChangePassword(st, pwd, newPwd); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if !st.Session.VerifyPasswordIdentity(newPwd) {
		t.Error("the session must verify the new password")
	}
	if ks := reloadTestIdentity(t, st, newPwd); ks.Username != "alice" {
		t.Errorf("reopened identity %q, want alice", ks.Username)
	}
	if _, ok := openTestSlot(t, st, pwd); ok {
		t.Error("the slot still opens with the old password")
	}
}
