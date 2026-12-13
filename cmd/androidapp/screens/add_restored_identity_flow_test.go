//go:build !race

package screens

import (
	"bytes"
	"strings"
	"testing"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// TestAddRestoredIdentityFlow: "Add identity", restore of an existing
// identity from its 24 words into the unlocked file, with this device's
// network password; both identities then open from the same file.
func TestAddRestoredIdentityFlow(t *testing.T) {
	orig, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	words, err := orig.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	h := newSessionHarness(t)
	h.show(BuildAddIdentityChoice)
	h.tap(i18n.T("cli.add_identity_kind_restore"))
	h.set(i18n.T("android.restore_words_prompt"), strings.Join(words, " "))
	h.set(i18n.T("android.username_prompt"), "bob")
	h.tap(i18n.T("android.restore_identity_only"))
	h.tap(i18n.T("android.restore_still_have_yes"))
	if h.hasText(i18n.T("android.restore_origin_join")) {
		t.Fatal("the backup's origin network password must not be asked: the device is already in its network")
	}

	fillPasswords(h, i18n.T("android.password_identity_prompt"), "id-pwd-1", "id-pwd-1")
	h.set(i18n.T("android.net_password_prompt"), "net-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.waitText(i18n.T("keystore.err_identity_password_collision"))

	fillPasswords(h, i18n.T("android.password_identity_prompt"), "id-pwd-2", "id-pwd-2")
	h.set(i18n.T("android.net_password_prompt"), "wrong")
	h.tap(i18n.T("android.continue"))
	h.waitText(i18n.T("tui.err_net_password_wrong"))

	h.set(i18n.T("android.net_password_prompt"), "net-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.waitText(devicenet.SelfToConfirmLine(false, IndoorSyncName(), ConfirmName()))

	bob, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-2")
	if err != nil || !ok {
		t.Fatalf("restored identity: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(bob.Identity.IdentityPubKey(), orig.IdentityPubKey()) {
		t.Fatal("the restored identity key differs from the original")
	}
	if _, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); err != nil || !ok {
		t.Fatalf("the host identity no longer opens: ok=%v err=%v", ok, err)
	}
}
