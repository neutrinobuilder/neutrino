package screens

import (
	"testing"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// TestProbeButtonReports: "Probe contacts now" reports in the Console as
// /cnt-active on desktop: an error without contacts, a notice while a
// cycle is already running.
func TestProbeButtonReports(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildNetworkLog)
	h.tap(i18n.T("android.probe_now"))
	waitConsole(h, i18n.T("tui.err_no_contacts_configured"))

	h.st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: testPub("bob")})
	if !h.st.TryStartProbing() {
		t.Fatal("a cycle is already running")
	}
	defer h.st.StopProbing()
	h.tap(i18n.T("android.probe_now"))
	waitConsole(h, i18n.T("tui.probe_in_progress"))
}
