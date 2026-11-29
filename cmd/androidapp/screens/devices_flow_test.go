//go:build !race

package screens

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// admitSibling creates another device file labelled label and adds its
// entry to h's sibling list, endorsed with h's network password, as an
// indoor sync does. It returns the entry as h now stores it.
func admitSibling(t *testing.T, h *uiHarness, label string) keystore.SiblingEntry {
	t.Helper()
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	ks.SetDeviceLabel(label)
	decoy, err := keystore.New("decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := keystore.CreateFile(filepath.Join(t.TempDir(), "keystore"), "pf", "id", "decoy-pwd", "net-sibling", ks, decoy, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, ok, err := u.SiblingSyncEntries()
	if err != nil || !ok {
		t.Fatalf("SiblingSyncEntries: ok=%v err=%v", ok, err)
	}
	if _, err := h.st.Session.EndorseSibling(h.st.KsPath, "net-pwd-1", entries[:1]); err != nil {
		t.Fatal(err)
	}
	d, _ := h.st.Session.Devices()
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, entries[0].DeviceID) {
			return s
		}
	}
	t.Fatal("the endorsed sibling is not listed")
	return keystore.SiblingEntry{}
}

// waitConsole waits until a Console line contains s: the network
// password checks run in a goroutine.
func waitConsole(h *uiHarness, s string) {
	h.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !consoleHas(h, s) {
		if time.Now().After(deadline) {
			h.t.Fatalf("console line %q never appeared; console: %q", s, h.st.ConsoleLines())
		}
		time.Sleep(20 * time.Millisecond)
	}
	settle()
}

// answerNetPassword types password into the network password dialog and
// confirms it.
func answerNetPassword(h *uiHarness, password string) {
	h.t.Helper()
	h.set(i18n.T("android.net_password_prompt"), password)
	h.tap(i18n.T("android.ok"))
}

func resetDevicePromptsFor(t *testing.T) {
	resetDevicePrompts()
	t.Cleanup(resetDevicePrompts)
}

// TestDevicesListRemoteNukeAndAlertDone drives the device buttons of the
// security page: the list without and with siblings, a remote nuke the
// network could never confirm refused, one refused with a wrong network
// password then asked and left to the other devices' confirmation, the
// alert it opens shown by the alert pop-up and marked done.
func TestDevicesListRemoteNukeAndAlertDone(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)

	h.tap(i18n.T("android.known_devices_button"))
	h.waitText(i18n.T("devices.case_one_loss"))
	h.tap("<")

	h.tap(i18n.T("android.remote_nuke_button"))
	if !consoleHas(h, i18n.T("tui.err_remote_nuke_unavailable")) {
		t.Fatal("remote nuke without the device channel: missing Console error")
	}

	h.tap(i18n.T("android.alert_done_button"))
	h.waitText(i18n.T("tui.err_alert_done_none"))
	h.tap("<")

	admitSibling(t, h, "tablet")
	phone := admitSibling(t, h, "phone")
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}

	h.tap(i18n.T("android.known_devices_button"))
	h.waitText(i18n.T("tui.siblings_list_title"))
	if !h.hasText("tablet") {
		t.Fatalf("the sibling is missing from the list: %q", h.texts())
	}
	h.tap("<")

	// Besides tablet only this device is valid: the order could never
	// reach the network threshold.
	h.tap(i18n.T("android.remote_nuke_button"))
	h.tap("tablet")
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, i18n.T("keystore.err_order_threshold", 1, 2))

	h.tap(i18n.T("android.remote_nuke_button"))
	h.tap("phone")
	h.waitText(fmt.Sprintf(i18n.T("android.remote_nuke_confirm"), "phone"))
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "wrong")
	waitConsole(h, i18n.T("tui.err_net_password_wrong"))
	if al := devicenet.OpenAlerts(h.st.Session); len(al) != 0 {
		t.Fatal("a wrong network password opened an alert")
	}

	h.tap(i18n.T("android.remote_nuke_button"))
	h.tap("phone")
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), "phone"))
	if _, ok := h.st.Session.PendingRemoteNuke(phone.DeviceID); ok {
		t.Fatal("the remote nuke is queued before the other devices confirm it")
	}

	h.st.ShowAlerts()
	h.waitText("phone")
	if !h.dialogOpen() {
		t.Fatal("the alert pop-up is not shown")
	}
	h.tap("<")

	h.tap(i18n.T("android.alert_done_button"))
	h.tap("phone")
	h.waitText(fmt.Sprintf(i18n.T("android.alert_done_confirm"), "phone"))
	h.tap(i18n.T("android.yes"))
	waitConsole(h, fmt.Sprintf(i18n.T("tui.alert_done_marked"), "phone"))
	if len(devicenet.PendingAlerts(devicenet.OpenAlerts(h.st.Session))) != 0 {
		t.Fatal("the alert is still pending on this device")
	}
}

// TestDeviceConfirmButton: with no sibling to confirm the button says
// so; a sibling endorsed by this device alone, as the third member of
// the network, is listed to confirm and offered by the button, and a
// failed request is reported in Console.
func TestDeviceConfirmButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath,
		AddressFromPub: func(ed25519.PublicKey) string { return "" }}

	h.tap(i18n.T("android.confirm_title"))
	h.waitText(i18n.T("tui.err_confirm_none"))
	h.tap("<")

	admitSibling(t, h, "tablet")
	admitSibling(t, h, "phone")
	h.tap(i18n.T("android.known_devices_button"))
	h.waitText(i18n.T("tui.sibling_to_confirm"))
	h.tap("<")

	h.tap(i18n.T("android.confirm_title"))
	h.tap("phone")
	waitConsole(h, fmt.Sprintf(i18n.T("tui.err_confirm_request"), "phone", ""))
}

// TestConfirmCodeShownWhenUnlocked: a code a sibling asks for is shown
// with the requester's name, and only once the interface is unlocked.
func TestConfirmCodeShownWhenUnlocked(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	h.st.Lock()
	h.st.OnConfirmCode("tablet", "ABCDEFGH")
	settle()
	if h.hasText("ABCDEFGH") {
		t.Fatal("the code is shown with the interface locked")
	}
	h.st.Unlock()
	ShowPendingDevicePrompts(h.st)
	h.waitText(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), "tablet", "ABCDEFGH"))
	h.tap("<")
}

// TestDeviceRemoveButton: with no other device of the identity the
// button says so; with one, it is offered, and asking to remove it as no
// longer in use reports the removal confirmed by this device alone.
func TestDeviceRemoveButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)

	h.tap(i18n.T("android.remove_title"))
	h.waitText(i18n.T("tui.err_remove_none"))
	h.tap("<")

	words, err := h.st.KS.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	other, err := keystore.ImportFromMnemonic(words, h.st.KS.Username)
	if err != nil {
		t.Fatal(err)
	}
	rec := other.OwnDeviceRecord()
	rec.Label = "tablet"
	h.st.KS.AppendKnownDevice(rec)
	h.st.KS.AdmitSiblingDevice(rec)

	h.tap(i18n.T("android.remove_title"))
	h.tap("tablet")
	h.tap(i18n.T("tui.remove_kind_dismissed"))
	waitConsole(h, fmt.Sprintf(i18n.T("tui.remove_progress"), "tablet", 1, 2))
}

// TestDeviceCosignButton: with nothing asked by the other devices the
// button says so; with a removal asked by phone it lists it and, on the
// tap, asks phone for its code (here unreachable: the Console says so).
func TestDeviceCosignButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)

	h.tap(i18n.T("android.cosign_title"))
	h.waitText(i18n.T("tui.err_cosign_none"))
	h.tap("<")

	words, err := h.st.KS.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	devices := map[string]*keystore.Keystore{"self": h.st.KS}
	for _, name := range []string{"tablet", "phone"} {
		other, err := keystore.ImportFromMnemonic(words, h.st.KS.Username)
		if err != nil {
			t.Fatal(err)
		}
		other.SetDeviceLabel(name)
		devices[name] = other
	}
	for round := 0; round < 3; round++ {
		for an, a := range devices {
			for bn, b := range devices {
				if an != bn {
					rec := b.OwnDeviceRecord()
					rec.Label = bn
					a.AppendKnownDevice(rec)
					a.AdmitSiblingDevice(rec)
				}
			}
		}
	}
	tabletDev, _ := devices["tablet"].ModelDevice()
	if err := devices["phone"].RequestRemoval(tabletDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	h.st.KS.ApplyOwnNews(*devices["phone"].OwnNews())
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}

	h.tap(i18n.T("android.cosign_title"))
	text := fmt.Sprintf(i18n.T("tui.cosign_removal"), "phone", "tablet", i18n.T("tui.cosign_kind_dismissed"))
	h.tap(text)
	waitConsole(h, fmt.Sprintf(i18n.T("tui.err_cosign_request"), "phone", ""))
}

// TestDetachButton: the detach button picks a sibling, asks confirmation
// and the network password; with no other member to confirm it the
// Console says it cannot be done.
func TestDetachButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	admitSibling(t, h, "tablet")
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}

	h.tap(i18n.T("android.detach_title"))
	h.tap("tablet")
	h.waitText(fmt.Sprintf(i18n.T("android.detach_confirm"), "tablet"))
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, i18n.T("keystore.err_order_threshold", 1, 2))
}
