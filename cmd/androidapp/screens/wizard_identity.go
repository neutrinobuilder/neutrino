package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// BuildWizardIdentity is the first-run step that creates the new identity
// (username only); the passwords follow in BuildWizardPasswords.
func BuildWizardIdentity(a fyne.App, st *appstate.State) fyne.CanvasObject {
	title := widget.NewLabel(i18n.T("wizard.intro"))
	title.Wrapping = fyne.TextWrapWord

	username := widget.NewEntry()
	username.SetPlaceHolder(i18n.T("android.username_prompt"))

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	next := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		if username.Text == "" {
			errLabel.SetText(i18n.T("wizard.err_username_required"))
			return
		}
		ks, err := keystore.New(username.Text)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		st.Draft = &appstate.WizardDraft{KS: ks, New: true}
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardPasswords(a, st) })
	})

	return container.NewVScroll(container.NewVBox(title, username, errLabel, hug(next)))
}
