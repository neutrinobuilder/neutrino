//go:build !race

package screens

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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

// TestDeleteIdentityFlow: a wrong identity password deletes nothing; with
// another identity in the file the right one deletes the open identity
// at once: back to the unlock screen, its password no longer opens
// anything, the other identity still does.
func TestDeleteIdentityFlow(t *testing.T) {
	h := newSessionHarness(t)
	other, err := keystore.New("work")
	if err != nil {
		t.Fatal(err)
	}
	if err := finishAddIdentity(h.st, other, "id-pwd-9", "net-pwd-1"); err != nil {
		t.Fatalf("second identity: %v", err)
	}
	h.show(BuildDeleteIdentity)
	ph := i18n.T("android.lock_password_placeholder")
	h.set(ph, "wrong")
	h.tap(i18n.T("android.del_identity_button"))
	h.waitText(i18n.T("tui.del_identity_wrong_password"))
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); !ok {
		t.Fatal("a wrong password deleted the identity")
	}
	h.set(ph, "id-pwd-1")
	h.tap(i18n.T("android.del_identity_button"))
	h.waitText(i18n.T("android.unlock_title"))
	if h.dialogOpen() {
		t.Fatal("a further confirmation was asked with another identity in the file")
	}
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); ok {
		t.Fatal("the deleted identity still opens")
	}
	if _, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-9"); err != nil || !ok {
		t.Fatalf("the other identity no longer opens: ok=%v err=%v", ok, err)
	}
}

// TestPasswordsSection: the button changing the passwords is in its own
// "Passwords" section of the settings, not under "Identity".
func TestPasswordsSection(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildAppSettings)
	texts := h.texts()
	idx := func(s string) int { return slices.Index(texts, s) }
	pw, ident := idx(i18n.T("android.settings_section_passwords")), idx(i18n.T("android.settings_section_identity"))
	if pw < 0 || ident < 0 || pw > ident {
		t.Fatalf("sections passwords %d, identity %d: %q", pw, ident, texts)
	}
	var order []string
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if lt, ok := labelOf(o); ok && lt != "" {
				order = append(order, flat(lt))
			} else if b, _, ok := buttonOf(o); ok {
				order = append(order, "[button] "+flat(b.Text))
			}
		}
	})
	btn := slices.Index(order, "[button] "+i18n.T("android.change_password_button"))
	if p, id := slices.Index(order, i18n.T("android.settings_section_passwords")), slices.Index(order, i18n.T("android.settings_section_identity")); btn < 0 || !(p < btn && btn < id) {
		t.Fatalf("change password button at %d, not between passwords %d and identity %d: %q", btn, p, id, order)
	}
}

// wipeOrder makes h's session record, when the network is closed,
// whether the identity still opens; it returns the session and the
// record.
func wipeOrder(h *uiHarness) (*keystore.UnlockedSlot, *bool) {
	var openAtClose bool
	var u *keystore.UnlockedSlot
	h.ui(func() {
		u = h.st.Session
		prev := h.st.Cancel
		h.st.Cancel = func() {
			_, openAtClose, _ = keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1")
			if prev != nil {
				prev()
			}
		}
	})
	return u, &openAtClose
}

// waitWiped waits until the file is gone and the session dropped, then
// checks that the network closed while the identity still opened and
// that a late save of the session does not write the file again.
func waitWiped(t *testing.T, h *uiHarness, u *keystore.UnlockedSlot, openAtClose *bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := os.Stat(h.st.KsPath)
		var cleared bool
		h.ui(func() { cleared = h.st.Session == nil })
		if os.IsNotExist(err) && cleared {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("file still there (%v) or session open (%v)", err, !cleared)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !*openAtClose {
		t.Fatal("the network was not closed before the overwrite")
	}
	if err := u.SaveSlot(h.st.KsPath); err == nil {
		t.Fatal("a save after the wipe must be refused")
	}
	if _, err := os.Stat(h.st.KsPath); !os.IsNotExist(err) {
		t.Fatal("a save after the wipe wrote the file again")
	}
}

// TestDeleteLastIdentityWipes: deleting the file's last identity closes
// the network, overwrites its slot, then wipes the file; no late save
// writes it again.
func TestDeleteLastIdentityWipes(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildDeleteIdentity)
	u, openAtClose := wipeOrder(h)
	h.set(i18n.T("android.lock_password_placeholder"), "id-pwd-1")
	h.tap(i18n.T("android.del_identity_button"))
	h.waitButton(i18n.T("android.yes"))
	h.tap(i18n.T("android.yes"))
	waitWiped(t, h, u, openAtClose)
}

// TestNukeWipes: "NUKE" closes the network, overwrites every slot, then
// wipes the file; no late save writes it again.
func TestNukeWipes(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildNuke)
	u, openAtClose := wipeOrder(h)
	h.set("NUKE", "NUKE")
	h.tap(i18n.T("android.nuke_confirm_button"))
	waitWiped(t, h, u, openAtClose)
}
