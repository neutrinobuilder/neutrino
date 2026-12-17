package screens

import (
	"errors"
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// BuildAddIdentity adds a real identity to the unlocked file (equivalent of
// `neutrino add-identity`): username and the new identity's own password,
// which must not open any other slot of the file. The file password stays
// the session's one. The new identity becomes reachable at the next
// unlock with its password.
func BuildAddIdentity(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_add_identity"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.add_identity_title"))
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Wrapping = fyne.TextWrapWord

	username := widget.NewEntry()
	username.SetPlaceHolder(i18n.T("android.username_prompt"))
	pwd1, strength, pwd2 := newPasswordFields(i18n.T("android.password_identity_prompt"))
	// The new identity joins this device's network: its network password
	// is asked every time (a duress session sets it, see AddRealIdentity).
	netPwd := widget.NewPasswordEntry()
	netPwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	var next *widget.Button
	next = widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		name := username.Text
		if name == "" {
			errLabel.SetText(i18n.T("wizard.err_username_required"))
			return
		}
		if msg := checkNewPassword(pwd1.Text, pwd2.Text, "wizard.err_empty_keystore_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		pwd, net := pwd1.Text, netPwd.Text
		newKs, err := keystore.New(name)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		// AddRealIdentity and SaveSlot run Argon2id: off the UI goroutine.
		next.Disable()
		go func() {
			err := finishAddIdentity(st, newKs, pwd, net)
			fyne.Do(func() {
				next.Enable()
				if errors.Is(err, keystore.ErrNetPassword) {
					errLabel.SetText(i18n.T("tui.err_net_password_wrong"))
					return
				}
				if err != nil {
					errLabel.SetText(err.Error())
					return
				}
				st.Nav.Replace(func() fyne.CanvasObject { return BuildAddIdentityDone(a, st, newKs) })
			})
		}()
	})

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title, username, pwd1, strength, pwd2, netPwd, errLabel, hug(next),
	))
}

// finishAddIdentity stores newKs in a new real slot of the session's
// file under passwordIdentity, with this device's network password
// netPassword, and writes the file.
func finishAddIdentity(st *appstate.State, newKs *keystore.Keystore, passwordIdentity, netPassword string) error {
	if !st.Session.PasswordIdentityAvailable(passwordIdentity) {
		return errors.New(i18n.T("keystore.err_identity_password_collision"))
	}
	_, newKi, err := st.Session.AddRealIdentity(passwordIdentity, netPassword, newKs)
	clear(newKi)
	if err != nil {
		return err
	}
	return st.SaveKS()
}

// BuildAddIdentityDone shows the new identity's QR/URI, then returns to
// the page add-identity was opened from.
func BuildAddIdentityDone(a fyne.App, st *appstate.State, newKs *keystore.Keystore) fyne.CanvasObject {
	title := widget.NewLabel(fmt.Sprintf(i18n.T("android.identity_added_done"), newKs.Username))
	title.Wrapping = fyne.TextWrapWord

	// The same QR code and URI block as the "Share" page (share.go).
	content := identityQRContent(newKs)
	var body *fyne.Container
	var page *container.Scroll
	uriToggle, uriBox := identityURIBlock(st, content, &page, func() { body.Refresh() })
	qrArea := identityQRArea(st, content)

	cont := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		st.Nav.Pop()
	})

	body = container.NewVBox(title, qrArea, uriToggle, uriBox, hug(cont))
	page = container.NewVScroll(body)
	return page
}

// BuildAddIdentityChoice asks whether "Add identity" creates a new
// identity or restores an existing one into this file, as the first
// question of `neutrino add-identity`.
func BuildAddIdentityChoice(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_add_identity"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("cli.add_identity_kind"))
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Wrapping = fyne.TextWrapWord
	newBtn := widget.NewButton(wb(st.Win, i18n.T("cli.add_identity_kind_new")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildAddIdentity(a, st) })
	})
	restoreBtn := widget.NewButton(wb(st.Win, i18n.T("cli.add_identity_kind_restore")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return buildAddRestoreSource(st) })
	})
	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title, hug(newBtn), hug(restoreBtn),
	))
}

// buildAddRestoreSource is the restore's words and backup page, leading
// into this file instead of a new one.
func buildAddRestoreSource(st *appstate.State) fyne.CanvasObject {
	return buildRestoreSource(st, func(ks *keystore.Keystore) {
		st.Nav.Replace(func() fyne.CanvasObject {
			return buildRestoreDevices(st, ks, false, func(toConfirm, _ bool) {
				st.Nav.Replace(func() fyne.CanvasObject { return buildAddRestoredIdentity(st, ks, toConfirm) })
			})
		})
	})
}

// buildAddRestoredIdentity asks the restored identity's own password and
// this device's network password, then adds it to the session's file
// (equivalent of addRestoredIdentity in cmd/main.go).
func buildAddRestoredIdentity(st *appstate.State, ks *keystore.Keystore, toConfirm bool) fyne.CanvasObject {
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("cli.add_identity_kind_restore"))
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Wrapping = fyne.TextWrapWord
	pwd1, strength, pwd2 := newPasswordFields(i18n.T("android.password_identity_prompt"))
	netPwd := widget.NewPasswordEntry()
	netPwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	var next *widget.Button
	next = widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		if msg := checkNewPassword(pwd1.Text, pwd2.Text, "wizard.err_empty_keystore_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		pwd, net := pwd1.Text, netPwd.Text
		next.Disable()
		go func() {
			err := finishAddRestoredIdentity(st, ks, pwd, net)
			fyne.Do(func() {
				next.Enable()
				if errors.Is(err, keystore.ErrNetPassword) {
					errLabel.SetText(i18n.T("tui.err_net_password_wrong"))
					return
				}
				if err != nil {
					errLabel.SetText(err.Error())
					return
				}
				st.Nav.Replace(func() fyne.CanvasObject { return buildAddRestoredIdentityDone(st, ks, toConfirm) })
			})
		}()
	})
	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title, pwd1, strength, pwd2, netPwd, errLabel, hug(next),
	))
}

// finishAddRestoredIdentity stores the restored ks in a new real slot of
// the session's file under passwordIdentity, with this device's network
// password netPassword, its address book with the decoy mirrors, and
// writes the file.
func finishAddRestoredIdentity(st *appstate.State, ks *keystore.Keystore, passwordIdentity, netPassword string) error {
	cfg := st.Config
	return st.Session.AddRestoredIdentity(st.KsPath, passwordIdentity, netPassword, ks, func(existingFirstNames map[string]bool) keystore.Contact {
		return devicenet.DecoyContact(cfg, existingFirstNames)
	})
}

// buildAddRestoredIdentityDone confirms the restore and, when other
// devices of the identity are left, how this one gets confirmed.
func buildAddRestoredIdentityDone(st *appstate.State, ks *keystore.Keystore, toConfirm bool) fyne.CanvasObject {
	done := widget.NewLabel(fmt.Sprintf(i18n.T("android.identity_restored_done"), ks.Username))
	done.Wrapping = fyne.TextWrapWord
	objs := []fyne.CanvasObject{done}
	if toConfirm {
		guide := widget.NewLabel(devicenet.SelfToConfirmLine(false, IndoorSyncName(), ConfirmName()))
		guide.Wrapping = fyne.TextWrapWord
		objs = append(objs, guide)
	}
	objs = append(objs, hug(widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() { st.Nav.Pop() })))
	return container.NewVScroll(container.NewVBox(objs...))
}
