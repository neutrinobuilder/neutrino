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

func TestRestoreIdentityFromWordsFlow(t *testing.T) {
	orig, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	words, err := orig.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}

	h := newUIHarness(t)
	h.show(BuildWizardChoice)
	h.tap(i18n.T("android.wizard_restore"))

	h.set(i18n.T("android.restore_words_prompt"), strings.Join(words[:23], " "))
	h.set(i18n.T("android.username_prompt"), "alice")
	h.tap(i18n.T("android.restore_identity_only"))
	if !h.hasText(strings.Split(i18n.T("android.err_need_24_words"), "%")[0]) {
		t.Fatalf("23 words: missing error; labels %q", h.texts())
	}

	h.set(i18n.T("android.restore_words_prompt"), strings.Join(words, " "))
	h.tap(i18n.T("android.restore_identity_only"))
	h.tap(i18n.T("android.restore_still_have_yes"))

	fillPair(h, "file-pwd-1", "id-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.set(i18n.T("android.duress_username_prompt"), "decoy")
	fillPasswords(h, i18n.T("android.duress_new_prompt"), "decoy-pwd-1", "decoy-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.set(i18n.T("android.device_label_prompt"), "tablet")
	fillPasswords(h, i18n.T("android.net_password_prompt"), "net-pwd-1", "net-pwd-1")
	h.tap(i18n.T("android.continue"))
	// Restored from the words alone while another device is left: how to
	// confirm this one, in the identity, with an indoor sync.
	h.waitText(devicenet.SelfToConfirmLine(false, IndoorSyncName(), ConfirmName()))
	h.tap(i18n.T("android.continue"))
	h.waitText(i18n.T("tui.conn_title"))
	// The file founded its own network at birth: it is valid in it, alone.
	if d, ok := h.st.Session.Devices(); !ok || len(d.Siblings) != 0 || len(d.NetOrder) != 1 || !h.st.Session.NetworkSelfValid() {
		t.Fatal("the restored file is not the valid founder of its own network")
	}

	if h.st.KS == nil || !bytes.Equal(h.st.KS.IdentityPubKey(), orig.IdentityPubKey()) {
		t.Fatal("the restored identity key differs from the original")
	}
	if h.st.KS.DeviceLabel != "tablet" {
		t.Errorf("device name %q, want the one chosen at restore", h.st.KS.DeviceLabel)
	}
}
