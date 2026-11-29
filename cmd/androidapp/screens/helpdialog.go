package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/internal/i18n"
)

// maxHelpDialogWinWidthPct/maxHelpDialogAbsoluteWidth: the same width
// formula as dialog/text.go (Fyne, dialog.ShowInformation), 90% of the
// current window with an absolute cap of 600 so it does not look too wide
// on large screens. maxHelpDialogWinHeightPct caps the height, which
// dialog.ShowInformation does not: a long help text would otherwise be cut
// off the screen.
const (
	maxHelpDialogWinWidthPct           = 0.9
	maxHelpDialogAbsoluteWidth float32 = 600
	maxHelpDialogWinHeightPct          = 0.7
)

// showHelpDialog shows a help text left-aligned and SCROLLABLE when it is
// taller than the available height. It replaces dialog.ShowInformation for
// every popup that explains something (page help, legend of the seen /
// seen-by dots); short transactional notices (invite sent, member added,
// ...) stay on dialog.ShowInformation.
//
// container.Scroll.SetMinSize is required: a Scroll's default MinSize is
// tiny by design ("this may cause the MinSize to be smaller than that of
// the passed object", container.NewScroll) and dialog.NewCustom sizes the
// popup ONLY from the content's MinSize.
func showHelpDialog(title, message string, win fyne.Window) {
	lbl := leftAlignedMessage(message)

	scroll := container.NewVScroll(lbl)
	winSize := win.Canvas().Size()
	width := fyne.Min(winSize.Width*maxHelpDialogWinWidthPct, maxHelpDialogAbsoluteWidth)
	height := winSize.Height * maxHelpDialogWinHeightPct
	scroll.SetMinSize(fyne.NewSize(width, height))

	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	content := container.NewBorder(hug(back), nil, nil, nil, scroll)

	d = dialog.NewCustomWithoutButtons(title, content, win)
	d.Show()
}

// showHelpDialogWithCopy is showHelpDialog with an extra "Copy" button, in
// the same layout as ShowCopyableError (back on top, copy at the bottom,
// scrollable content in between); it always copies the whole text. Used by
// the "Info" entry of the application menu (menu.go), so the exact running
// version can be pasted into a report.
func showHelpDialogWithCopy(title, message string, win fyne.Window) {
	lbl := leftAlignedMessage(message)

	scroll := container.NewVScroll(lbl)
	winSize := win.Canvas().Size()
	width := fyne.Min(winSize.Width*maxHelpDialogWinWidthPct, maxHelpDialogAbsoluteWidth)
	height := winSize.Height * maxHelpDialogWinHeightPct
	scroll.SetMinSize(fyne.NewSize(width, height))

	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	copyBtn := widget.NewButton(wb(win, i18n.T("android.copy")), func() {
		fyne.CurrentApp().Clipboard().SetContent(message)
	})
	content := container.NewBorder(hug(back), hug(copyBtn), nil, nil, scroll)

	d = dialog.NewCustomWithoutButtons(title, content, win)
	d.Show()
}

// showInfoWithURICopy is showInfo with a "Copy" button copying uri, the
// popup of /cnt-info ("c" in the TUI popup): the popup stays open and the
// confirmation line is appended to the text, once.
func showInfoWithURICopy(title, message, uri string, win fyne.Window) {
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })

	lbl := leftAlignedMessage(message)
	scroll := container.NewVScroll(lbl)
	winSize := win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))

	copied := false
	copyBtn := widget.NewButton(wb(win, i18n.T("android.copy")), func() {
		fyne.CurrentApp().Clipboard().SetContent(uri)
		if !copied {
			copied = true
			lbl.SetText(message + "\n\n" + i18n.T("tui.info_copy_uri_done"))
		}
	})
	content := container.NewBorder(hug(back), hug(copyBtn), nil, nil, scroll)
	d = dialog.NewCustomWithoutButtons(title, content, win)
	d.Show()
}

// leftAlignedMessage builds a left-aligned, wrapping widget.Label. Fyne's
// constructors that take a plain string message (dialog.NewConfirm,
// dialog.ShowInformation, dialog.NewInformation, ...) always center it
// (dialog/text.go: newLabel, Alignment: fyne.TextAlignCenter), while in
// this app every box is left-aligned and only buttons are centered on
// their row. showConfirm/showInfo below pass this Label as content instead
// of the raw string: use them for every new confirmation or notice popup.
func leftAlignedMessage(message string) *widget.Label {
	lbl := widget.NewLabel(message)
	lbl.Wrapping = fyne.TextWrapWord
	lbl.Alignment = fyne.TextAlignLeading
	return lbl
}

// showConfirm is the equivalent of dialog.NewConfirm(...).Show() with a
// left-aligned message (see leftAlignedMessage), through
// dialog.NewCustomConfirm, which takes a fyne.CanvasObject. Its own
// "Yes"/"No" buttons (android.yes/android.no) replace Fyne's defaults:
// dialog.NewConfirm uses lang.L, Fyne's INTERNAL localization, independent
// of internal/i18n and never configured here, so it would stay in English
// whatever the user's language.
func showConfirm(title, message string, callback func(bool), win fyne.Window) {
	newConfirm(title, message, callback, win).Show()
}

// newConfirm builds the dialog of showConfirm without showing it, for a
// caller that must be able to close it by itself (Hide calls callback with
// false).
func newConfirm(title, message string, callback func(bool), win fyne.Window) *dialog.ConfirmDialog {
	scroll := container.NewVScroll(leftAlignedMessage(message))
	winSize := win.Canvas().Size()
	// As wide as possible, with no absolute cap unlike
	// maxHelpDialogAbsoluteWidth above: a base64 public key or fingerprint
	// (44+ characters) needs all the horizontal room to avoid breaking over
	// too many lines.
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	return dialog.NewCustomConfirm(title, i18n.T("android.yes"), i18n.T("android.no"), scroll, callback, win)
}

// showInfo is the equivalent of dialog.ShowInformation with a left-aligned
// message (see leftAlignedMessage), through dialog.ShowCustom with a
// single close button (android.close, as showHelpDialog/ShowCopyableError).
// The message always goes in a Scroll with SetMinSize (as showConfirm):
// /cnt-info contains the line "uri: nu://username/base64pubkey[/mlkemPub
// [/mldsaPub]]", a single token TextWrapWord cannot break, and an
// unconstrained wrapping Label would grow to fit it, wider than the
// screen. No absolute width cap (unlike maxHelpDialogAbsoluteWidth above):
// a base64 fingerprint or URI needs all the horizontal room.
func showInfo(title, message string, win fyne.Window) {
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })

	scroll := container.NewVScroll(leftAlignedMessage(message))
	winSize := win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))

	content := container.NewBorder(hug(back), nil, nil, nil, scroll)
	d = dialog.NewCustomWithoutButtons(title, content, win)
	d.Show()
}
