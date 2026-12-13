package screens

import (
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/androidfs"
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// BuildWizardDone is the wizard's last step: it creates the keystore file
// from st.Draft (the identity, the decoy identity, default settings),
// opens the identity's slot and continues to the pre-connection step.
func BuildWizardDone(a fyne.App, st *appstate.State) fyne.CanvasObject {
	title := widget.NewLabel(i18n.T("android.identity_ready_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newErrLabel()

	var cont *widget.Button
	cont = widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		d := st.Draft
		// CreateFile runs Argon2id for every slot: off the UI goroutine.
		cont.Disable()
		go func() {
			removePlainConfig(a)
			session, err := createKeystoreFile(st.KsPath, d, a.Preferences().String("lang"))
			fyne.Do(func() {
				cont.Enable()
				if err != nil {
					errLabel.SetText(i18n.T("wizard.err_save_keystore", err))
					return
				}
				st.Draft = nil
				openSession(a, st, session)
				enterShell(a, st)
			})
		}()
	})
	objs := []fyne.CanvasObject{title}
	// A new identity starts on one device: what that means against the
	// loss and the theft of the device, as the desktop wizard prints.
	if st.Draft != nil && st.Draft.New {
		lines := append([]string{i18n.T("devices.case_one_title")}, devicenet.CaseLines(1, keymodel.Threshold(1))...)
		lines = append(lines, devicenet.MissingLine(1, keymodel.Threshold(1)))
		caseText := widget.NewLabel(strings.Join(lines, "\n\n"))
		caseText.Wrapping = fyne.TextWrapWord
		objs = append(objs, caseText)
	}
	// Restored while another device of the identity is left: how this
	// device gets confirmed, as the desktop restore prints.
	if st.Draft != nil && st.Draft.ToConfirm {
		guide := widget.NewLabel(devicenet.SelfToConfirmLine(st.Draft.Joined, IndoorSyncName(), ConfirmName()))
		guide.Wrapping = fyne.TextWrapWord
		objs = append(objs, guide)
	}
	objs = append(objs, errLabel, hug(cont))
	return container.NewVScroll(container.NewVBox(objs...))
}

// createKeystoreFile writes a new keystore file at path holding d's
// identity and a new decoy identity, with the default settings. The
// contacts of an identity restored from a backup are inserted back with
// their decoy mirrors, names in lang.
func createKeystoreFile(path string, d *appstate.WizardDraft, lang string) (*keystore.UnlockedSlot, error) {
	duress, err := keystore.New(d.DuressUsername)
	if err != nil {
		return nil, err
	}
	d.KS.SetDeviceLabel(d.DeviceLabel)
	duress.SetDeviceLabel(d.DeviceLabel)
	cfg := security.AndroidDefaultConfig()
	settings, err := config.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	contacts := d.KS.TakeLiveContacts()
	session, err := keystore.CreateFile(path, d.PasswordFile, d.PasswordIdentity, d.DuressPassword, d.NetPassword, d.KS, duress, settings)
	if err != nil {
		return nil, err
	}
	cfg.Lang = lang
	if err := session.RestoreAddressBook(path, contacts, func(existingFirstNames map[string]bool) keystore.Contact {
		return devicenet.DecoyContact(cfg, existingFirstNames)
	}); err != nil {
		return nil, err
	}
	return session, nil
}

// removePlainConfig overwrites and deletes a config.json left in the app's
// private directory and drops the lock and timed nuke thresholds once kept
// in the app preferences: the settings live in the keystore's encrypted
// settings section, only the language, network and theme stay in the
// preferences.
func removePlainConfig(a fyne.App) {
	a.Preferences().RemoveValue("interface_lock_timeout")
	a.Preferences().RemoveValue("time_nuke_timeout")
	path, err := androidfs.ConfigPath(a)
	if err != nil {
		return
	}
	if _, err := os.Stat(path); err == nil {
		_ = secureDelete(path, 10)
	}
}
