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
// fingerprint and confirm it in the own graph.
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
	h.st.KS.AdmitSiblingDevice(rec)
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
}

// TestRestoreDevicesPage: after the words and the backup, "Yes" asks the
// network password of the device that made the backup, refused when
// wrong, and goes on to the passwords; "No" records the restore as all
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
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return buildRestoreDevices(a, st, ks) })
	h.tap(i18n.T("android.restore_still_have_yes"))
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

	ks = restore()
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject { return buildRestoreDevices(a, st, ks) })
	h.tap(i18n.T("android.restore_still_have_no"))
	h.waitText(i18n.T("wizard.file_password_intro"))
	if !ks.ModelRestoreAsk {
		t.Fatal("restore with every device lost not recorded")
	}
}

// TestDevicesListSummary: the devices page shows the case text for the
// valid devices, each device with its state, the devices missing, and a
// tap on a device asks its state with "in use" first.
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
	h.st.KS.AdmitSiblingDevice(rec)
	h.show(BuildDevices)
	h.ui(func() { showDevicesList(h.st) })
	h.waitText(i18n.T("devices.case_loss_expiry_two"))
	h.waitText(i18n.T("devices.identity_title"))
	h.waitText(fmt.Sprintf(i18n.T("devices.missing_three"), 1))
	h.tap("tablet")
	h.waitText(fmt.Sprintf(i18n.T("tui.remove_kind_title"), "tablet"))
	if !h.hasButton(i18n.T("tui.root_sub_in_use")) {
		t.Fatal("no in use choice")
	}
}
