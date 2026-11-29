package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildWizardChoice is the step after the language and before the
// identity: create a new identity or restore one from 24 words (the
// Android equivalent of `neutrino restore`). No identity exists yet here,
// so no overwrite warning: this screen is reachable only when there is no
// keystore.
func BuildWizardChoice(a fyne.App, st *appstate.State) fyne.CanvasObject {
	title := widget.NewLabel("Neutrino")
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	newBtn := widget.NewButton(wb(st.Win, i18n.T("android.wizard_new_identity")), func() {
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardIdentity(a, st) })
	})
	restoreBtn := widget.NewButton(wb(st.Win, i18n.T("android.wizard_restore")), func() {
		st.Nav.Push(func() fyne.CanvasObject { return BuildRestore(a, st) })
	})

	return container.NewVBox(title, hug(newBtn), hug(restoreBtn))
}
