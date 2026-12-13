package screens

import (
	"fmt"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"strings"
	"testing"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestRestoreAskDismissed: after a restore with no other device left,
// the questions name the other device of the identity; "no longer in use
// or broken" and nothing missing keep the key, show this device's
// fingerprint, confirm it in the own graph and ask the removal of the
// device no longer in use, shown on its button in the devices list.
func TestRestoreAskDismissed(t *testing.T) {
	h := newSessionHarness(t)
	words, err := h.st.KS.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	tablet, err := keystore.ImportFromMnemonic(words, h.st.KS.Username)
	if err != nil {
		t.Fatal(err)
	}
	rec := tablet.OwnDeviceRecord()
	rec.Label = "tablet"
	h.st.KS.AppendKnownDevice(rec)
	h.st.KS.EndorseDeviceRecord(rec)
	h.st.KS.RestoredAllLost()
	if !h.st.KS.RestoreAskReady() {
		t.Fatal("questions not due with no contact")
	}
	h.show(BuildDevices)
	h.ui(func() { startRestoreAsk(h.st) })
	h.waitText(fmt.Sprintf(i18n.T("tui.root_sub_state_title"), "tablet"))
	h.tap(i18n.T("tui.cosign_kind_dismissed"))
	h.waitText(i18n.T("tui.restore_ask_extra"))
	h.tap(i18n.T("tui.restore_ask_extra_no"))
	waitConsole(h, strings.SplitN(i18n.T("tui.restore_ask_dismissed"), "%s", 2)[0])
	if !consoleHas(h, h.st.KS.OwnFingerprint()) {
		t.Fatalf("fingerprint not shown: %q", h.st.ConsoleLines())
	}
	if h.st.KS.RestoreAskReady() {
		t.Fatal("questions still due")
	}
	me, _ := h.st.KS.ModelDevice()
	if st, _ := h.st.KS.ModelOwnGraph().State(me.ID(), time.Now().Unix()); st != keymodel.Valid {
		t.Fatalf("own device after keeping the key: %v", st)
	}
	// "No longer in use or broken" asked its removal, as from the
	// devices list, and the device's button says so.
	var old keystore.OwnDevice
	for _, d := range h.st.KS.OwnDevices() {
		if d.Label == "tablet" {
			old = d
		}
	}
	if !old.Dismissed || old.Removal != 1 {
		t.Fatalf("tablet after the restore questions: dismissed %v, removal %d", old.Dismissed, old.Removal)
	}
	h.ui(func() { showDevicesList(h.st) })
	h.waitButton("tablet")
	if !strings.Contains(strings.Join(h.texts(), "\n"), i18n.T("tui.cosign_kind_dismissed")) {
		t.Fatalf("no longer in use not shown beside the button: %q", h.texts())
	}
}

// TestRestoreAskNamesBackupOrigin: the question on the device the
// backup came from says so.
func TestRestoreAskNamesBackupOrigin(t *testing.T) {
	h := newSessionHarness(t)
	words, err := h.st.KS.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	tablet, err := keystore.ImportFromMnemonic(words, h.st.KS.Username)
	if err != nil {
		t.Fatal(err)
	}
	rec := tablet.OwnDeviceRecord()
	rec.Label = "tablet"
	h.st.KS.AppendKnownDevice(rec)
	h.st.KS.EndorseDeviceRecord(rec)
	h.st.KS.RestoredAllLost()
	dev, _ := tablet.ModelDevice()
	id := dev.ID()
	h.st.KS.RestoreOrigin = id[:]
	h.show(BuildDevices)
	h.ui(func() { startRestoreAsk(h.st) })
	h.waitText(fmt.Sprintf(i18n.T("tui.restore_ask_state_origin"), "tablet"))
}

// TestRestoreDevicesPage: after the words and the backup, "Yes" asks
// whether the device that made the backup still exists; yes asks its
// network password, refused when wrong, and goes on to the passwords, no
// goes on with no password; "No" records the restore as all
// lost.
func TestRestoreDevicesPage(t *testing.T) {
	h := newSessionHarness(t)
	invite, err := h.st.Session.NewInvite("net-pwd-1")
	if err != nil {
		t.Fatal(err)
	}
	data, err := h.st.Session.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	words, _ := h.st.KS.Mnemonic()
	restore := func() *keystore.Keystore {
		ks, err := keystore.ImportFromBackupFile(words, data)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}

	ks := restore()
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return buildWizardRestoreDevices(a, st, ks) })
	h.tap(i18n.T("android.restore_still_have_yes"))
	h.waitText(fmt.Sprintf(i18n.T("restore.origin_exists"), "phone"))
	h.tap(i18n.T("android.yes"))
	h.waitText(fmt.Sprintf(i18n.T("restore.origin_net_password_intro"), "phone"))
	h.set(i18n.T("android.net_password_prompt"), "wrong")
	h.tap(i18n.T("android.restore_origin_join"))
	h.waitText(i18n.T("tui.err_net_password_wrong"))
	h.set(i18n.T("android.net_password_prompt"), "net-pwd-1")
	h.tap(i18n.T("android.restore_origin_join"))
	h.waitText(i18n.T("wizard.file_password_intro"))
	if ks.ModelRestoreAsk {
		t.Fatal("restore with a device left marked as all lost")
	}

	// The device the backup came from no longer exists: no password.
	ks = restore()
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return buildWizardRestoreDevices(a, st, ks) })
	h.tap(i18n.T("android.restore_still_have_yes"))
	h.waitText(fmt.Sprintf(i18n.T("restore.origin_exists"), "phone"))
	h.tap(i18n.T("android.no"))
	h.waitText(i18n.T("wizard.file_password_intro"))
	if ks.ModelRestoreAsk {
		t.Fatal("restore with a device left marked as all lost")
	}

	ks = restore()
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return buildWizardRestoreDevices(a, st, ks) })
	h.tap(i18n.T("android.restore_still_have_no"))
	h.waitText(i18n.T("wizard.file_password_intro"))
	if !ks.ModelRestoreAsk {
		t.Fatal("restore with every device lost not recorded")
	}
}

// TestDevicesListSummary: the devices list shows first this device,
// then a button per other device with its state beside it, then the
// help with the case text and the devices missing; a tap on a device
// asks its state with "in use" first.
func TestDevicesListSummary(t *testing.T) {
	h := newSessionHarness(t)
	words, _ := h.st.KS.Mnemonic()
	tablet, err := keystore.ImportFromMnemonic(words, h.st.KS.Username)
	if err != nil {
		t.Fatal(err)
	}
	rec := tablet.OwnDeviceRecord()
	rec.Label = "tablet"
	h.st.KS.AppendKnownDevice(rec)
	h.st.KS.EndorseDeviceRecord(rec)
	h.show(BuildDevices)
	h.ui(func() { showDevicesList(h.st) })
	h.waitText(i18n.T("devices.case_loss_expiry_two"))
	h.waitText(i18n.T("devices.identity_title"))
	h.waitText(fmt.Sprintf(i18n.T("devices.missing_three"), 1))
	// Order, as /dev-list: the situation (this device), the devices to
	// pick, each with its state and fingerprint beside its button, then
	// the help.
	all := strings.Join(h.texts(), "\n")
	ident := strings.Index(all, i18n.T("devices.identity_title"))
	pick := strings.Index(all, i18n.T("devices.pick_title"))
	tab := strings.Index(all, i18n.T("devices.state_valid")+" · ")
	add := strings.Index(all, i18n.T("devices.add_title"))
	if ident < 0 || pick < 0 || tab < 0 || add < 0 || !(ident < pick && pick < tab && tab < add) || !strings.Contains(all, i18n.T("android.confirm_title")) {
		t.Fatalf("order identity %d, pick %d, tablet row %d, add %d: %q", ident, pick, tab, add, all)
	}
	if !h.hasButton("tablet") {
		t.Fatal("no button for the tablet")
	}
	h.tap("tablet")
	h.waitText(fmt.Sprintf(i18n.T("tui.remove_kind_title"), "tablet"))
	if !h.hasButton(i18n.T("tui.root_sub_in_use")) {
		t.Fatal("no in use choice")
	}
}
