package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildWizardDuress sets up the file's decoy identity, always present:
// its username and its own password, which must differ from the real
// identity's password.
func BuildWizardDuress(a fyne.App, st *appstate.State) fyne.CanvasObject {
	intro := wrappedLabel(i18n.T("android.duress_intro"))
	username := widget.NewEntry()
	username.SetPlaceHolder(i18n.T("android.duress_username_prompt"))
	pwd1, strength, pwd2 := newPasswordFields(i18n.T("android.duress_new_prompt"))
	errLabel := newErrLabel()

	next := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		if username.Text == "" {
			errLabel.SetText(i18n.T("wizard.err_username_required"))
			return
		}
		if msg := checkNewPassword(pwd1.Text, pwd2.Text, "wizard.err_empty_duress_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		if pwd1.Text == st.Draft.PasswordIdentity {
			errLabel.SetText(i18n.T("wizard.err_duress_same_as_real"))
			return
		}
		st.Draft.DuressUsername = username.Text
		st.Draft.DuressPassword = pwd1.Text
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardDevice(a, st) })
	})

	return container.NewVScroll(container.NewVBox(intro, username, pwd1, strength, pwd2, errLabel, hug(next)))
}
