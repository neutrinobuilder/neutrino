//go:build !race

package screens

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
)

// TestNetCardButtons drives the two entry buttons of the devices page:
// the network card shown on its own page and closed with "<"; on a device
// with siblings, shown after leaving its network; a pasted text that is
// not a card refused.
func TestNetCardButtons(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.markConnected()
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath,
		AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) }}
	h.show(BuildDevices)

	h.tap(i18n.T("android.net_show_card_button"))
	h.waitText(i18n.T("devices.net_card_info", h.st.KS.DeviceLabel, NetAddDeviceName()))
	h.waitButton(i18n.T("android.net_card_copy"))
	h.tap("<")
	waitConsole(h, i18n.T("devices.net_card_closed"))

	h.waitButton(i18n.T("android.net_add_device_button"))
	h.tap(i18n.T("android.net_add_device_button"))
	h.set(i18n.T("android.net_card_paste"), "nu-net://not-a-card")
	h.tap(i18n.T("android.ok"))
	h.waitText(i18n.T("keystore.err_net_card_invalid"))
	h.tap("<")

	admitSibling(t, h, "tablet")
	h.waitButton(i18n.T("android.net_show_card_button"))
	h.tap(i18n.T("android.net_show_card_button"))
	h.waitText(i18n.T("devices.net_card_leave_first"))
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, i18n.T("devices.net_left"))
	h.waitButton(i18n.T("android.net_card_copy"))
	if d, _ := h.st.Session.Devices(); len(d.Siblings) != 0 {
		t.Fatalf("after leaving: %d siblings", len(d.Siblings))
	}
	h.tap("<")
}

// TestNetLeaveButton drives "Leave the network": refused on a device
// alone; with a sibling, confirmed and with the network password, the
// device leaves and forms a network of its own.
func TestNetLeaveButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.markConnected()
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath,
		AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) }}
	h.show(BuildDevices)

	h.tap(i18n.T("android.net_leave_button"))
	h.waitText(i18n.T("keystore.err_net_leave_alone"))
	h.tap("<")

	admitSibling(t, h, "tablet")
	h.waitButton(i18n.T("android.net_leave_button"))
	h.tap(i18n.T("android.net_leave_button"))
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, i18n.T("devices.net_left"))
	d, _ := h.st.Session.Devices()
	if len(d.Siblings) != 0 || len(d.NetOrder) != 1 {
		t.Fatalf("after leaving: %d siblings", len(d.Siblings))
	}
}
