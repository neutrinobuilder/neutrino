//go:build !race

package screens

import (
	"strings"
	"testing"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

func consoleHas(h *uiHarness, s string) bool {
	for _, l := range h.st.ConsoleLines() {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func TestAddContactFromURIFlow(t *testing.T) {
	h := newSessionHarness(t)
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	uri := identityQRContent(bob)

	h.show(BuildAddContact)
	h.set(i18n.T("android.peer_uri_prompt"), "not-a-uri")
	h.tap(i18n.T("android.add_contact"))
	if !h.dialogOpen() || !h.hasButton(i18n.T("android.copy_error")) || h.hasButton(i18n.T("android.yes")) {
		t.Fatalf("invalid URI: expected the error dialog; labels %q", h.texts())
	}
	h.tap("<")

	h.set(i18n.T("android.peer_uri_prompt"), uri)
	h.tap(i18n.T("android.add_contact"))
	h.tap(i18n.T("android.yes"))
	h.setEntry(h.entry("bob"), "Bobby")
	h.tap(i18n.T("android.ok"))

	c, ok := h.st.KS.GetContactByPub(bob.IdentityPubKey())
	if !ok || c.LocalName != "Bobby" || c.Username != "bob" {
		t.Fatalf("contact not saved as expected: ok=%v %+v", ok, c)
	}
	if h.entryText(h.entry(i18n.T("android.peer_uri_prompt"))) != "" {
		t.Error("the URI field must be cleared after the add")
	}
	if !consoleHas(h, "Bobby (bob)") {
		t.Errorf("no Console line for the added contact: %q", h.st.ConsoleLines())
	}

	// The same key again is refused.
	h.set(i18n.T("android.peer_uri_prompt"), uri)
	h.tap(i18n.T("android.add_contact"))
	if !h.hasText(strings.Split(i18n.T("android.err_contact_exists"), "%")[0]) {
		t.Fatalf("duplicate contact: expected the error dialog; labels %q", h.texts())
	}
	h.tap("<")

	// Our own key is refused.
	self := identityQRContent(h.st.KS)
	h.set(i18n.T("android.peer_uri_prompt"), self)
	h.tap(i18n.T("android.add_contact"))
	if !h.hasText(i18n.T("android.err_contact_is_self")) {
		t.Fatalf("own key: missing error; labels %q", h.texts())
	}
}

func TestChangeIdentityPasswordFlow(t *testing.T) {
	h := newSessionHarness(t)
	h.show(func(a fyneApp, st *appStateT) fyneObj { return BuildPasswordChange(a, st, passwordIdentity) })

	h.set(i18n.T("android.change_password_old_prompt"), "id-pwd-1")
	fillPasswords(h, i18n.T("android.new_password_prompt"), "id-pwd-2", "id-pwd-x")
	h.tap(i18n.T("android.change_password_button"))
	if !h.hasText(i18n.T("android.err_password_mismatch")) {
		t.Fatal("mismatch: missing error")
	}

	h.set(i18n.T("android.change_password_old_prompt"), "wrong-old")
	fillPasswords(h, i18n.T("android.new_password_prompt"), "id-pwd-2", "id-pwd-2")
	h.tap(i18n.T("android.change_password_button"))
	if !h.hasText(i18n.T("tui.passwd_choice_identity")) || consoleHas(h, i18n.T("tui.pwd_updated")) {
		t.Fatal("wrong old password: the page must stay open with no confirmation")
	}
	if !h.hasText(i18n.T("cli.err_wrong_current_password")) {
		t.Fatalf("wrong old password: missing error; labels %q", h.texts())
	}
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-2"); ok {
		t.Fatal("a wrong old password changed the password")
	}

	h.set(i18n.T("android.change_password_old_prompt"), "id-pwd-1")
	h.tap(i18n.T("android.change_password_button"))
	if !consoleHas(h, i18n.T("tui.pwd_updated")) {
		t.Fatalf("no Console confirmation: %q", h.st.ConsoleLines())
	}
	if _, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-2"); err != nil || !ok {
		t.Fatalf("the new password does not open the identity: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); ok {
		t.Fatal("the old password still opens the identity")
	}
}

func TestChangeNetPasswordFlow(t *testing.T) {
	h := newSessionHarness(t)
	h.show(func(a fyneApp, st *appStateT) fyneObj { return BuildPasswordChange(a, st, passwordNet) })

	h.set(i18n.T("android.net_password_old_prompt"), "wrong")
	fillPasswords(h, i18n.T("android.net_password_new_prompt"), "net-pwd-2", "net-pwd-2")
	h.tap(i18n.T("android.change_password_button"))
	if !h.hasText(i18n.T("tui.err_net_password_wrong")) {
		t.Fatalf("wrong network password: missing error; labels %q", h.texts())
	}

	h.set(i18n.T("android.net_password_old_prompt"), "net-pwd-1")
	h.tap(i18n.T("android.change_password_button"))
	if !consoleHas(h, i18n.T("tui.net_pwd_changed")) {
		t.Fatalf("no Console confirmation: %q", h.st.ConsoleLines())
	}
}

func TestBackupRejectsWrongNetPassword(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildBackup)
	words, err := h.st.KS.Mnemonic()
	if err != nil || len(words) != 24 {
		t.Fatalf("mnemonic: %d words, err %v", len(words), err)
	}
	if !h.hasText(words[0] + "  " + words[1]) {
		t.Fatal("the 24 words are not on the page")
	}

	h.set(i18n.T("android.net_password_prompt"), "wrong")
	h.tap(i18n.T("android.backup_show_qr_animated"))
	if !h.hasText(i18n.T("tui.err_net_password_wrong")) {
		t.Fatalf("wrong network password: missing error; labels %q", h.texts())
	}

	h.set(i18n.T("android.net_password_prompt"), "net-pwd-1")
	h.tap(i18n.T("android.backup_show_qr_animated"))
	if !h.hasText(i18n.T("android.backup_qr_animated_title")) {
		t.Fatalf("right network password: the animated QR page is not shown; labels %q", h.texts())
	}
	h.tap("<")
}
