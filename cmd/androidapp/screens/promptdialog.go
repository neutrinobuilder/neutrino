package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/internal/i18n"
)

// ShowTextPrompt shows a dialog with a single text field, for a short
// string (local name of a contact or group) without building a whole
// screen. onSubmit is not called if the user cancels.
func ShowTextPrompt(title, placeholder, initial string, parent fyne.Window, onSubmit func(text string)) {
	entry := widget.NewEntry()
	entry.SetPlaceHolder(placeholder)
	entry.SetText(initial)

	d := dialog.NewCustomConfirm(title, i18n.T("android.ok"), i18n.T("android.cancel"), entry, func(ok bool) {
		if ok {
			onSubmit(entry.Text)
		}
	}, parent)
	d.Show()
}
