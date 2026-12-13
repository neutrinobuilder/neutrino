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

// waitConsole waits until a Console line contains s, within uiWait:
// the network password checks run in
// a goroutine, and in the e2e the line can depend on a delivery from a
// desktop sibling.
func waitConsole(h *uiHarness, s string) {
	h.t.Helper()
	deadline := time.Now().Add(uiWait)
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
	if !consoleHas(h, i18n.T("tui.err_not_connected")) {
		t.Fatal("remote nuke before the connection: missing Console error")
	}
	h.markConnected()
	h.tap(i18n.T("android.remote_nuke_button"))
	if !consoleHas(h, i18n.T("tui.err_remote_nuke_unavailable")) {
		t.Fatal("remote nuke without the device channel: missing Console error")
	}

	h.tap(i18n.T("android.alert_done_button"))
	h.waitText(i18n.T("tui.err_alert_done_none"))
	h.tap("<")

	admitSibling(t, h, "tablet")
	phone := admitSibling(t, h, "phone")
	h.markConnected()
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
	h.waitText(fmt.Sprintf(i18n.T("tui.remove_since_prompt"), "phone"))
	h.tap(i18n.T("android.ok"))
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
	h.markConnected()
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

// TestNewConfirmCodeReplacesShown: a second sibling's request, arriving
// while the first one's code is on screen, replaces it, as on desktop.
func TestNewConfirmCodeReplacesShown(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	h.st.OnConfirmCode("workstation", "JKFQDYYB")
	h.waitText(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), "workstation", "JKFQDYYB"))
	h.st.OnConfirmCode("tmux", "BO3K57KL")
	h.waitText(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), "tmux", "BO3K57KL"))
	if h.hasText("JKFQDYYB") {
		t.Fatal("the first code is still shown")
	}
	h.tap("<")
	settle()
	if h.hasText("BO3K57KL") {
		t.Fatal("the popup did not close")
	}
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
	h.st.KS.EndorseDeviceRecord(rec)

	h.tap(i18n.T("android.remove_title"))
	h.tap("tablet")
	h.tap(i18n.T("tui.remove_kind_dismissed"))
	waitConsole(h, fmt.Sprintf(i18n.T("tui.remove_progress"), "tablet", 1, 2))
}

// TestDeviceCosignButton: with nothing asked by the other devices the
// button says so; a removal asked by phone is not in the list but in the
// question on the identity, whose confirmation asks phone for its code
// (here unreachable: the Console says so).
func TestDeviceCosignButton(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	h.markConnected()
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
					a.EndorseDeviceRecord(rec)
				}
			}
		}
	}
	tabletDev, _ := devices["tablet"].ModelDevice()
	if err := devices["phone"].RequestRemoval(tabletDev.ID(), keymodel.Dismissed, time.Time{}); err != nil {
		t.Fatal(err)
	}
	h.st.KS.ApplyOwnNews(*devices["phone"].OwnNews())
	h.markConnected()
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}

	h.tap(i18n.T("android.cosign_title"))
	h.waitText(i18n.T("tui.err_cosign_none"))
	h.tap("<")

	probeAskOpen = false
	probeAskLater = map[string]bool{}
	h.ui(func() { askAfterProbe(h.st) })
	h.waitText(fmt.Sprintf(i18n.T("devices.removal_question"), "phone", "tablet", i18n.T("tui.cosign_kind_dismissed")))
	h.tap(fmt.Sprintf(i18n.T("devices.removal_confirm"), "phone"))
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
	h.markConnected()
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}

	h.tap(i18n.T("android.detach_title"))
	h.tap("tablet")
	h.waitText(fmt.Sprintf(i18n.T("android.detach_confirm"), "tablet"))
	h.tap(i18n.T("android.yes"))
	answerNetPassword(h, "net-pwd-1")
	waitConsole(h, i18n.T("keystore.err_order_threshold", 1, 2))
}

// TestDismissAsksBrokenOfSilentDevice: "no longer in use or broken" on a
// sibling heard from recently but silent now asks whether it is broken,
// with its last sign of life, before any removal; "It is broken" asks the
// removal.
func TestDismissAsksBrokenOfSilentDevice(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)

	tablet := admitSibling(t, h, "tablet")
	h.markConnected()
	h.st.Device = &devicenet.Channel{Session: h.st.Session, KsPath: h.st.KsPath}
	if k, _ := h.st.Device.DismissCheck(tablet.DeviceID); k != devicenet.DismissAsk {
		t.Fatalf("a sibling heard from now and silent: kind %d, want DismissAsk", k)
	}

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
	h.st.KS.EndorseDeviceRecord(rec)
	var target keystore.OwnDevice
	for _, d := range h.st.KS.OwnDevices() {
		if d.Label == "tablet" {
			target = d
		}
	}
	target.Sibling = tablet.DeviceID

	h.ui(func() { dismiss(h.st, target) })
	h.waitText(devicenet.DismissAskLine(target, tablet.LastSeen))
	if consoleHas(h, fmt.Sprintf(i18n.T("tui.remove_progress"), "tablet", 1, 2)) {
		t.Fatal("removal asked before the answer")
	}
	h.tap(i18n.T("devices.dismiss_broken"))
	waitConsole(h, fmt.Sprintf(i18n.T("tui.remove_progress"), "tablet", 1, 2))
}

// TestAlertPopupRebuiltWhileShown: an alert opened again while the alert
// popup is on screen rebuilds it; once closed, it does not show again.
func TestAlertPopupRebuiltWhileShown(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	tablet := admitSibling(t, h, "tablet")
	if err := h.st.Session.EmitAlert(h.st.KsPath, tablet.DeviceID); err != nil {
		t.Fatal(err)
	}
	h.st.ShowAlerts()
	h.waitText(i18n.T("tui.alert_popup_title"))
	h.st.ShowAlerts()
	h.waitText(i18n.T("tui.alert_popup_title"))
	h.tap("<")
	settle()
	time.Sleep(300 * time.Millisecond)
	settle()
	if h.dialogOpen() {
		t.Fatalf("alert popup shown again after closing: %q", h.texts())
	}
}

// TestAlertNotShownUntilPopup: a question about a device whose alert the
// popup has not shown yet waits (alertNotShown) until the popup shows it.
func TestAlertNotShownUntilPopup(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildDevices)
	tablet := admitSibling(t, h, "tablet")
	if err := h.st.Session.EmitAlert(h.st.KsPath, tablet.DeviceID); err != nil {
		t.Fatal(err)
	}
	if !alertNotShown(h.st, tablet.DeviceID) {
		t.Fatal("alert counted as shown before the popup")
	}
	h.st.ShowAlerts()
	h.waitText(i18n.T("tui.alert_popup_title"))
	if alertNotShown(h.st, tablet.DeviceID) {
		t.Fatal("alert still waiting after the popup showed it")
	}
}

// TestSelfConfirmedPopup: a sibling confirmed this device: a pop-up and
// a Console line say so.
func TestSelfConfirmedPopup(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildConsole)
	h.st.OnSelfConfirmed()
	h.waitText(i18n.T("devices.self_confirmed"))
	h.tap("<")
	waitConsole(h, i18n.T("devices.self_confirmed"))
}

// TestConfirmHintPopup: a sibling valid on the other devices and to
// confirm here: a dialog and a Console event propose /dev-confirm.
func TestConfirmHintPopup(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildConsole)
	text := i18n.T("devices.confirm_hint", "netbook")
	h.st.OnConfirmHint("netbook")
	h.waitText(text)
	h.tap("<")
	waitConsole(h, text)
}

// TestAttackConfirmCodeHiddenWhileLocked: whoever picks up the locked
// phone does not read the confirmation code a sibling asked to show.
func TestAttackConfirmCodeHiddenWhileLocked(t *testing.T) {
	resetDevicePromptsFor(t)
	h := newSessionHarness(t)
	installDeviceHooks(h.st)
	h.show(BuildConsole)
	h.st.Lock()
	h.st.OnConfirmCode("sib", "ABCDEFGH")
	time.Sleep(300 * time.Millisecond)
	if h.hasText("ABCDEFGH") {
		t.Fatal("the code is shown while the interface is locked")
	}
}
