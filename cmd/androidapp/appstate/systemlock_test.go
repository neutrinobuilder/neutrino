package appstate

import (
	"testing"
	"time"

	"neutrino/internal/keystore"
)

// TestSystemLock: the OS lock signal locks the interface whenever an
// identity is open, with or without a PIN.
func TestSystemLock(t *testing.T) {
	var s State
	s.SystemLock()
	if s.InterfaceLocked() {
		t.Fatal("locked without an open identity")
	}
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	s.KS = ks
	notified := false
	s.SetOnLockChanged(func(locked bool) { notified = locked })
	s.SystemLock()
	if !s.InterfaceLocked() || !notified {
		t.Fatal("screen off did not lock the interface without a PIN")
	}
}

// TestCheckAutoLockWithoutPIN: the inactivity lock fires without a PIN,
// the identity password unlocks.
func TestCheckAutoLockWithoutPIN(t *testing.T) {
	var s State
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	s.KS = ks
	s.SetLockTimeout(time.Millisecond)
	s.lockMu.Lock()
	s.lastActivityAt = time.Now().Add(-time.Second)
	s.lockMu.Unlock()
	s.CheckAutoLock()
	if !s.InterfaceLocked() {
		t.Fatal("inactivity did not lock the interface without a PIN")
	}
}
