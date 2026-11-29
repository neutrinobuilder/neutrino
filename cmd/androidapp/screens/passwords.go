package screens

import (
	"errors"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// passwordKind selects which password BuildPasswordChange changes.
type passwordKind int

const (
	passwordIdentity passwordKind = iota
	passwordDuress
	passwordNet
)

// passwordChoiceKeys are the choice labels, in passwordKind order, the
// same as the desktop /sec-passwd popup.
var passwordChoiceKeys = []string{
	"tui.passwd_choice_identity",
	"tui.passwd_choice_duress",
	"tui.passwd_choice_net",
}

// showPasswordChoice asks which password to change, as the desktop
// /sec-passwd popup, then opens that password's page.
func showPasswordChoice(a fyne.App, st *appstate.State) {
	var d dialog.Dialog
	objs := []fyne.CanvasObject{}
	for i, k := range passwordChoiceKeys {
		kind := passwordKind(i)
		objs = append(objs, hug(widget.NewButton(wb(st.Win, i18n.T(k)), func() {
			d.Hide()
			st.Nav.Push(func() fyne.CanvasObject { return BuildPasswordChange(a, st, kind) })
		})))
	}
	objs = append(objs, hug(widget.NewButton(wb(st.Win, i18n.T("android.cancel")), func() { d.Hide() })))
	d = dialog.NewCustomWithoutButtons(i18n.T("tui.passwd_choice_title"), container.NewVBox(objs...), st.Win)
	d.Show()
}

// BuildPasswordChange changes one of the three passwords, the same flows
// as the desktop: the identity password and the device network password
// ask for the current one, the decoy password does not (it is reached
// through the real identity's slot). On success the result goes to the
// Console and the page closes.
func BuildPasswordChange(a fyne.App, st *appstate.State, kind passwordKind) fyne.CanvasObject {
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T(passwordChoiceKeys[kind]))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newErrLabel()

	objs := []fyne.CanvasObject{container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)), title}
	var old *widget.Entry
	newPrompt, emptyKey := i18n.T("android.new_password_prompt"), "wizard.err_empty_password"
	switch kind {
	case passwordIdentity:
		old = widget.NewPasswordEntry()
		old.SetPlaceHolder(i18n.T("android.change_password_old_prompt"))
	case passwordDuress:
		objs = append(objs, wrappedLabel(i18n.T("android.duress_intro")))
		newPrompt, emptyKey = i18n.T("android.duress_new_prompt"), "wizard.err_empty_duress_password"
	case passwordNet:
		old = widget.NewPasswordEntry()
		old.SetPlaceHolder(i18n.T("android.net_password_old_prompt"))
		newPrompt, emptyKey = i18n.T("android.net_password_new_prompt"), "wizard.err_empty_net_password"
	}
	if old != nil {
		objs = append(objs, old)
	}
	pwd1, strength, pwd2 := newPasswordFields(newPrompt)

	apply := widget.NewButton(wb(st.Win, i18n.T("android.change_password_button")), func() {
		errLabel.SetText("")
		if msg := checkNewPassword(pwd1.Text, pwd2.Text, emptyKey); msg != "" {
			errLabel.SetText(msg)
			return
		}
		var err error
		var done string
		switch kind {
		case passwordIdentity:
			err, done = security.ChangePassword(st, old.Text, pwd1.Text), "tui.pwd_updated"
		case passwordDuress:
			err, done = security.SetDuress(st, pwd1.Text), "tui.duress_set"
		case passwordNet:
			err, done = security.ChangeNetPassword(st, old.Text, pwd1.Text), "tui.net_pwd_changed"
			if errors.Is(err, keystore.ErrNetPassword) {
				errLabel.SetText(i18n.T("tui.err_net_password_wrong"))
				return
			}
		}
		if err != nil {
			errLabel.SetText(err.Error())
			return
		}
		st.AppendConsoleEvent(i18n.T(done))
		st.Nav.Pop()
	})

	objs = append(objs, pwd1, strength, pwd2, errLabel, hug(apply))
	return container.NewVScroll(container.NewVBox(objs...))
}
