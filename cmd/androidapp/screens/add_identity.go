package screens

import (
	"errors"
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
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
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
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
	if _, _, err := st.Session.AddRealIdentity(passwordIdentity, netPassword, newKs); err != nil {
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
	qrArea := identityQRArea(a, st, content)

	cont := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		st.Nav.Pop()
	})

	body = container.NewVBox(title, qrArea, uriToggle, uriBox, hug(cont))
	page = container.NewVScroll(body)
	return page
}
