//go:build !race

package screens

import (
	"fmt"
	"testing"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
)

// TestCntInfoPickerSelfAndContact drives /cnt-info as the TUI: a picker
// with "self" on top (also with no contacts), our own info and a
// contact's, each with the URI copy and its confirmation line.
func TestCntInfoPickerSelfAndContact(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildConsole)

	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/cnt-info") })
	h.waitButton(client.InfoSelf)
	h.tap(client.InfoSelf)
	selfURI := client.IdentityURI(h.st.KS.Username, h.st.KS.CardOf(nil))
	h.waitText(fmt.Sprintf(i18n.T("tui.my_info_header"), h.st.KS.Username))
	if !h.hasText(selfURI) {
		t.Fatalf("own URI (with ML-DSA) missing: %q", h.texts())
	}
	h.tap(i18n.T("android.copy"))
	if got := h.app.Clipboard().Content(); got != selfURI {
		t.Fatalf("clipboard = %q, want own URI", got)
	}
	h.waitText(i18n.T("tui.info_copy_uri_done"))
	h.tap("<")

	pub := addTestContact(t, h, "bob")
	c, _ := h.st.KS.GetContactByPub(pub)
	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/cnt-info") })
	h.waitButton(client.InfoSelf)
	h.tap(localNamePlaceholder(c) + " (" + truncUsername(c.Username) + ")")
	h.waitText(fmt.Sprintf(i18n.T("tui.contact_info_header"), c.DisplayName(), c.Username))
	for _, want := range []string{
		client.IdentityURI(c.Username, h.st.KS.CardOf(c.IdentityPub)),
		i18n.T("tui.info_last_seen_never"),
		i18n.T("tui.info_seen_by_peer_never"),
	} {
		if !h.hasText(want) {
			t.Fatalf("contact info: %q missing from %q", want, h.texts())
		}
	}
	h.tap(i18n.T("android.copy"))
	if got := h.app.Clipboard().Content(); got != client.IdentityURI(c.Username, h.st.KS.CardOf(c.IdentityPub)) {
		t.Fatalf("clipboard = %q, want the contact's URI", got)
	}
}
