package security

import "testing"

func TestSetDuressEmptyRejected(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if err := SetDuress(st, ""); err == nil {
		t.Fatal("expected an error for an empty decoy password")
	}
}

func TestSetDuressSameAsRealPasswordRejected(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	if err := SetDuress(st, pwd); err == nil {
		t.Fatal("expected an error for the real identity's password")
	}
	if ks, ok := openTestSlot(t, st, pwd); !ok || ks.IsDuress {
		t.Error("the real identity's password must still open the real slot")
	}
}

func TestSetDuressChangesDecoyPassword(t *testing.T) {
	st, _ := newTestState(t, "alice")
	newPwd := "new-decoy-password-long"
	if err := SetDuress(st, newPwd); err != nil {
		t.Fatalf("SetDuress: %v", err)
	}
	if ks, ok := openTestSlot(t, st, newPwd); !ok || !ks.IsDuress {
		t.Error("the new password must open the decoy slot")
	}
	if _, ok := openTestSlot(t, st, testDuressPassword); ok {
		t.Error("the old decoy password must no longer open any slot")
	}
}
