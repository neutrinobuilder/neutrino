package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// ShowCopyableError replaces dialog.ShowError, which shows the message in
// a non-selectable widget.Label with no copy button: here the message is a
// read-only Label (an Entry would look like an input field) with an
// explicit "Copy" button that puts the whole text on the clipboard.
//
// It also always logs to st.AppendConsole: a popup goes away on a tap, the
// log stays, so an error raised while the user was not looking (or while
// navigating elsewhere, fyne.Do from a background goroutine) is not lost.
func ShowCopyableError(err error, st *appstate.State) {
	msg := err.Error()
	st.AppendConsoleError(msg)
	parent := st.Win

	text := widget.NewLabel(msg)
	text.Wrapping = fyne.TextWrapWord

	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	copyBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy_error")), func() {
		fyne.CurrentApp().Clipboard().SetContent(msg)
	})

	content := container.NewBorder(hug(back), hug(copyBtn), nil, nil, container.NewVScroll(text))

	d = dialog.NewCustomWithoutButtons(i18n.T("android.error_title"), content, parent)
	size := parent.Canvas().Size()
	d.Resize(fyne.NewSize(size.Width*0.9, size.Height*0.6))
	d.Show()
}
