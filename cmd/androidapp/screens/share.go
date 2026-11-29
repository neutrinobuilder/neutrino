package screens

import (
	"neutrino/internal/client"
	"neutrino/internal/keystore"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// identityQRContent builds the identity URI shown in the QR code:
// nu://username/card (client.IdentityURI), with the card of this device.
// It exceeds the capacity of a single QR frame, and BuildShare below
// falls back to ShowIdentityQR (animated fountain code).
func identityQRContent(ks *keystore.Keystore) string {
	return client.IdentityURI(ks.Username, ks.CardOf(nil))
}

// BuildShare shows the user's identity code (QR code and nu://... text) to
// share out of band with whoever wants to add it as a contact: the "Share"
// entry of the application "⋮" menu (menu.go, appMenuItems), reachable at
// any time, with the explanation on the page.
func BuildShare(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_share"))
	title := widget.NewLabel(i18n.T("android.share_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	explainer := widget.NewLabel(i18n.T("android.share_explainer"))
	explainer.Wrapping = fyne.TextWrapWord

	content := identityQRContent(st.KS)
	var body *fyne.Container
	var page *container.Scroll
	uriToggle, uriBox := identityURIBlock(st, content, &page, func() { body.Refresh() })
	qrArea := identityQRArea(a, st, content)

	body = container.NewVBox(
		// Page "⋮" menu BEFORE "<", leftmost, as every other page (see backup.go).
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		explainer,
		qrArea,
		uriToggle,
		uriBox,
	)
	page = container.NewVScroll(body)
	return page
}

// identityURIBlock returns the identity URI content as the "Share" page
// shows it: a toggle button and, below it, the block it opens and closes
// (starting closed) with "Copy", "Save to file" and the URI text between
// "Go to the end" and "Go to the start" (uriJumpButtons, scrolling *page,
// the page's Scroll). refresh relayouts the page holding both
// (Container.Show()/Hide() recompute only themselves, never the parent).
func identityURIBlock(st *appstate.State, content string, page **container.Scroll, refresh func()) (toggle fyne.CanvasObject, box *fyne.Container) {
	// widget.Label, not a disabled Entry (light gray, hard to read): an
	// explicit "Copy" button gives the exact text without the look of an
	// input field.
	uriLabel := widget.NewLabel(content)
	// TextWrapBreak, not TextWrapWord: the URI is a single token without
	// spaces (base64 of 3 concatenated keys), so WrapWord has no place to
	// break it. WrapBreak breaks at character level.
	uriLabel.Wrapping = fyne.TextWrapBreak
	uriLabel.TextStyle = fyne.TextStyle{Monospace: true}

	copyBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy")), func() {
		fyne.CurrentApp().Clipboard().SetContent(content)
	})

	// "Save to file": raw text (nu://...), not an image, through the same
	// save dialog as the backup export (saveToFile). The file can be
	// read back from "Read QR code > File" (qrread.go, readQrFromFile), which
	// also accepts a text-only file.
	saveFileBtn := widget.NewButton(wb(st.Win, i18n.T("android.share_save_file")), func() {
		saveToFile(st, "neutrino-identity-"+time.Now().Format("20060102")+".txt", []byte(content))
	})

	// Same collapse/expand as the URI block of each contact (contacts.go,
	// identityToggleBtn/identityBox): the URI broken character by character
	// can fill several screens. Starts collapsed, with the same i18n label.
	toEnd, toStart := uriJumpButtons(st, page)
	box = container.NewVBox(hug(copyBtn), hug(saveFileBtn), hug(toEnd), uriLabel, hug(toStart))
	box.Hide()
	expanded := false
	var toggleBtn *widget.Button
	toggleBtn = widget.NewButton(wb(st.Win, i18n.T("android.contact_identity_toggle")), func() {
		expanded = !expanded
		if expanded {
			box.Show()
		} else {
			box.Hide()
		}
		setAlertIcon(toggleBtn, expanded)
		refresh()
	})
	setAlertIcon(toggleBtn, expanded)
	return container.NewCenter(hug(toggleBtn)), box
}

// identityQRArea returns the QR code of the identity URI content. With
// the ML-DSA-65 key the URI almost always exceeds the capacity of a
// single QR frame. Below the limit, a large static QR code; above it, a
// button opens the animated fountain code page (buildQRSendAnimationRaw,
// as /cnt-show-qr): a fountain code is rebuilt from any number of frames
// in any order, while a static multi-page code has no reading order a
// scanner can know.
func identityQRArea(a fyne.App, st *appstate.State, content string) fyne.CanvasObject {
	if len(content) <= 2953 {
		// Twice the default size (qrImage/256px).
		return container.NewCenter(qrImageSized(content, 512))
	}
	showQRBtn := widget.NewButton(wb(st.Win, i18n.T("android.backup_show_qr")), func() {
		st.Nav.Push(func() fyne.CanvasObject {
			return buildQRSendAnimationRaw(a, st, i18n.T("android.backup_show_qr"), []byte(content))
		})
	})
	return hug(showQRBtn)
}

// ShowIdentityQR shows ONLY the identity QR code, the Console action
// /cnt-show-qr (client.CmdShowQR), without the title, explanation and URI
// text of the "Share" page (BuildShare). Always an animated fountain code
// (qroptical, as buildQRSendAnimationRaw for animated backup/sync), never
// a static code paged over several screens: a fountain reader rebuilds the
// content from any number of frames in any order. No encryption (unlike
// backup/sync): the content is the public identity the "Share" page
// already shows in clear.
func ShowIdentityQR(a fyne.App, st *appstate.State) fyne.CanvasObject {
	content := identityQRContent(st.KS)
	return buildQRSendAnimationRaw(a, st, i18n.T("android.backup_show_qr"), []byte(content))
}
