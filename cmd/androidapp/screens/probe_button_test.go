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

// TestTorRestartButton: "Restart Tor" restarts the network and reports
// in the Console as /net-tor-restart; on I2P the page has no such button.
func TestTorRestartButton(t *testing.T) {
	h := newSessionHarness(t)
	h.st.NetworkName = "Tor"
	h.st.Transport = &isoTransport{}
	h.show(BuildNetworkLog)
	h.tap(i18n.T("android.tor_restart"))
	waitConsole(h, i18n.T("tui.tor_restart_done"))

	h2 := newSessionHarness(t)
	h2.st.NetworkName = "I2P"
	h2.show(BuildNetworkLog)
	if h2.hasButton(i18n.T("android.tor_restart")) {
		t.Fatal("I2P has no Tor restart")
	}
}
