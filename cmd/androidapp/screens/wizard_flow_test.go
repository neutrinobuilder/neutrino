//go:build !race

package screens

import (
	"fyne.io/fyne/v2"
	"os"
	"testing"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// fillPasswords fills a newPasswordFields pair (password + confirmation).
func fillPasswords(h *uiHarness, placeholder, pwd, confirm string) {
	h.t.Helper()
	h.set(placeholder, pwd)
	h.set(i18n.T("android.password_confirm_prompt"), confirm)
}

// fillPair fills the two confirmation fields of a page with two password
// pairs (wizard passwords page), in page order.
func fillPair(h *uiHarness, first, second string) {
	h.t.Helper()
	confirms := h.entries(i18n.T("android.password_confirm_prompt"))
	if len(confirms) != 2 {
		h.t.Fatalf("confirmation fields = %d, want 2", len(confirms))
	}
	h.set(i18n.T("android.password_file_prompt"), first)
	h.setEntry(confirms[0], first)
	h.set(i18n.T("android.password_identity_prompt"), second)
	h.setEntry(confirms[1], second)
}

// runWizard walks the whole new-identity wizard and returns once the
// pre-connection page is shown.
func runWizard(h *uiHarness) {
	h.t.Helper()
	h.show(BuildWizardChoice)
	h.tap(i18n.T("android.wizard_new_identity"))

	h.tap(i18n.T("android.continue"))
	if !h.hasText(i18n.T("wizard.err_username_required")) {
		h.t.Fatal("empty username: missing error")
	}
	h.set(i18n.T("android.username_prompt"), "alice")
	h.tap(i18n.T("android.continue"))

	fillPair(h, "file-pwd-1", "id-pwd-1")
	confirms := h.entries(i18n.T("android.password_confirm_prompt"))
	h.setEntry(confirms[1], "different")
	h.tap(i18n.T("android.continue"))
	if !h.hasText(i18n.T("android.err_password_mismatch")) {
		h.t.Fatal("mismatched identity password: missing error")
	}
	h.setEntry(confirms[1], "id-pwd-1")
	h.tap(i18n.T("android.continue"))

	h.set(i18n.T("android.duress_username_prompt"), "decoy")
	fillPasswords(h, i18n.T("android.duress_new_prompt"), "id-pwd-1", "id-pwd-1")
	h.tap(i18n.T("android.continue"))
	if !h.hasText(i18n.T("wizard.err_duress_same_as_real")) {
		h.t.Fatal("decoy password equal to the identity one: missing error")
	}
	fillPasswords(h, i18n.T("android.duress_new_prompt"), "decoy-pwd-1", "decoy-pwd-1")
	h.tap(i18n.T("android.continue"))

	fillPasswords(h, i18n.T("android.net_password_prompt"), "file-pwd-1", "file-pwd-1")
	h.tap(i18n.T("android.continue"))
	if !h.hasText(i18n.T("keystore.err_net_password_reused")) {
		h.t.Fatal("network password equal to the file one: missing error")
	}
	fillPasswords(h, i18n.T("android.net_password_prompt"), "net-pwd-1", "net-pwd-1")
	h.set(i18n.T("android.device_label_prompt"), "phone")
	h.tap(i18n.T("android.continue"))

	h.tap(i18n.T("android.continue"))
	h.waitText(i18n.T("android.preconnect_title"))
}

func TestWizardCreatesKeystoreThenUnlock(t *testing.T) {
	h := newUIHarness(t)
	runWizard(h)

	if _, err := os.Stat(h.st.KsPath); err != nil {
		t.Fatalf("keystore file not written: %v", err)
	}
	if h.st.KS == nil || h.st.KS.Username != "alice" || h.st.KS.DeviceLabel != "phone" {
		t.Fatalf("session after the wizard: %+v", h.st.KS)
	}
	if h.st.Draft != nil {
		t.Error("the wizard draft must be cleared once the keystore is written")
	}

	// The decoy slot opens with its own password.
	if s, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "decoy-pwd-1"); err != nil || !ok || s.Identity.Username != "decoy" {
		t.Fatalf("decoy slot: ok=%v err=%v", ok, err)
	}

	// A fresh start on the same file: unlock page.
	u := newUIHarness(t)
	u.st.KsPath = h.st.KsPath
	u.show(BuildUnlock)
	u.set(i18n.T("android.password_file_prompt"), "file-pwd-1")
	u.set(i18n.T("android.password_identity_prompt"), "wrong")
	u.tap(i18n.T("android.unlock"))
	u.waitText(i18n.T("keystore.err_wrong_password"))
	if u.st.KS != nil {
		t.Fatal("a wrong password must not open a session")
	}
	fileEntry := u.entry(i18n.T("android.password_file_prompt"))
	var focused fyne.Focusable
	u.ui(func() { focused = u.st.Win.Canvas().Focused() })
	if focused != fyne.Focusable(fileEntry) {
		t.Fatalf("after a wrong password the focus is on %T, want the file password field", focused)
	}

	u.set(i18n.T("android.password_identity_prompt"), "id-pwd-1")
	u.tap(i18n.T("android.unlock"))
	u.waitText(i18n.T("android.preconnect_title"))
	if u.st.KS == nil || u.st.KS.Username != "alice" {
		t.Fatalf("unlock opened the wrong identity: %+v", u.st.KS)
	}
}
