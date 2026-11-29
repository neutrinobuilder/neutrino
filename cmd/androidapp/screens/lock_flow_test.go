//go:build !race

package screens

import (
	"testing"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// pad types digits on the numeric keypad of the page (lock setup or lock
// screen) and, if submit, taps OK.
func pad(h *uiHarness, digits string, submit bool) {
	h.t.Helper()
	for _, d := range digits {
		h.tap(string(d))
	}
	if submit {
		h.tap("OK")
	}
}

// setPIN runs the lock setup page: PIN, confirmation, decoy marker digit,
// marker position.
func setPIN(h *uiHarness, pin, marker, pos string) {
	h.t.Helper()
	h.show(BuildLockSetup)
	pad(h, "123", true)
	if !h.hasText(i18n.T("tui.err_lock_pin_too_short")) {
		h.t.Fatal("short PIN: missing error")
	}
	pad(h, pin, true)
	pad(h, "9999", true)
	if !h.hasText(i18n.T("android.err_password_mismatch")) {
		h.t.Fatal("wrong confirmation: missing error")
	}
	pad(h, pin, true)
	pad(h, pin, true)
	pad(h, marker, false)
	pad(h, "99", true)
	if !h.hasText(i18n.T("tui.err_lock_duress_position_invalid")) {
		h.t.Fatal("marker position past the PIN: missing error")
	}
	pad(h, pos, true)
	if !consoleHas(h, i18n.T("tui.lock_set")) {
		h.t.Fatalf("PIN not confirmed in the Console: %q", h.st.ConsoleLines())
	}
}

func lockNow(h *uiHarness) {
	h.ui(h.st.Lock)
}

func TestLockPINSetupAndUnlock(t *testing.T) {
	h := newSessionHarness(t)
	setPIN(h, "4321", "7", "2")

	if r := h.st.KS.CheckLockSecret("4321"); r != keystore.LockCheckOK {
		t.Fatalf("CheckLockSecret(PIN) = %v, want OK", r)
	}
	if r := h.st.KS.CheckLockSecret("47321"); r != keystore.LockCheckDuress {
		t.Fatalf("CheckLockSecret(PIN with the marker) = %v, want Duress", r)
	}

	lockNow(h)
	if !h.st.InterfaceLocked() {
		t.Fatal("the interface is not locked")
	}
	pad(h, "1111", true)
	if !h.hasText(i18n.T("tui.interface_lock_wrong_secret")) || !h.st.InterfaceLocked() {
		t.Fatal("wrong PIN: must stay locked with an error")
	}
	pad(h, "4321", true)
	if h.st.InterfaceLocked() {
		t.Fatal("right PIN: still locked")
	}

	// The identity password unlocks too.
	lockNow(h)
	h.set(i18n.T("android.lock_password_placeholder"), "id-pwd-1")
	h.tap(i18n.T("android.lock_unlock_button"))
	if h.st.InterfaceLocked() {
		t.Fatal("identity password: still locked")
	}
}

func TestLockDecoyPINSwitchesToDecoyIdentity(t *testing.T) {
	h := newSessionHarness(t)
	setPIN(h, "4321", "7", "2")
	lockNow(h)
	pad(h, "47321", true)
	h.waitText(i18n.T("android.preconnect_title"))

	if h.st.KS == nil || h.st.KS.Username != "decoy" {
		t.Fatalf("after the decoy PIN the session must be the decoy identity: %+v", h.st.KS)
	}
	if h.st.InterfaceLocked() {
		t.Error("the decoy session must be unlocked")
	}
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); ok {
		t.Fatal("the real identity still opens after the decoy PIN")
	}
}
