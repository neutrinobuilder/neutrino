package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildAddContact is the same add-contact pipeline as BuildContacts
// (peerURI/addBtn/qrBtn, addContactFromURI/showQrSourceDialog), reachable
// also BEFORE connecting from the "Add contact" entry of the "⋮"
// application menu (menu.go, appMenuItems). It does not need st.Transport:
// Keystore.AddContact only writes locally.
func BuildAddContact(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_add_contact"))
	title := widget.NewLabel(i18n.T("android.add_contact"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	explainer := widget.NewLabel(i18n.T("android.add_contact_explainer"))
	explainer.Wrapping = fyne.TextWrapWord

	peerURI := widget.NewEntry()
	peerURI.SetPlaceHolder(i18n.T("android.peer_uri_prompt"))
	addBtn := widget.NewButton(wb(st.Win, i18n.T("android.add_contact")), func() {
		addContactFromURI(st, peerURI.Text, func() {
			peerURI.SetText("")
		})
	})
	qrBtn := widget.NewButton(wb(st.Win, i18n.T("android.read_qr")), func() {
		showQrSourceDialog(a, st, func(uri string) {
			addContactFromURI(st, uri, nil)
		})
	})

	body := container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		explainer,
		hug(addBtn),
		peerURI,
		hug(qrBtn),
	)
	return container.NewVScroll(body)
}
