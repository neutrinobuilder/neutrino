package screens

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
	"neutrino/internal/termuxenv"
)

// newPasswordFields returns a password entry with the given placeholder,
// the strength label updated while typing, and the confirmation entry.
func newPasswordFields(placeholder string) (pwd1 *widget.Entry, strength *widget.Label, pwd2 *widget.Entry) {
	pwd1 = widget.NewPasswordEntry()
	pwd1.SetPlaceHolder(placeholder)
	strength = widget.NewLabel("")
	strength.Wrapping = fyne.TextWrapWord
	pwd1.OnChanged = func(s string) {
		if s == "" {
			strength.SetText("")
			return
		}
		strength.SetText(i18n.T("android.password_strength", shared.PasswordStrength(s).Label()))
	}
	pwd2 = widget.NewPasswordEntry()
	pwd2.SetPlaceHolder(i18n.T("android.password_confirm_prompt"))
	return pwd1, strength, pwd2
}

// checkNewPassword returns the error text for a new password and its
// confirmation, "" when both are valid. emptyKey is the catalog key
// shown for an empty password.
func checkNewPassword(pwd1, pwd2, emptyKey string) string {
	if pwd1 == "" {
		return i18n.T(emptyKey)
	}
	if pwd1 != pwd2 {
		return i18n.T("android.err_password_mismatch")
	}
	return ""
}

// newErrLabel returns the red, wrapping label used for a form's errors.
func newErrLabel() *autoHideLabel {
	l := newAutoHideLabel()
	l.Importance = widget.DangerImportance
	l.Wrapping = fyne.TextWrapWord
	return l
}

// wrappedLabel returns a wrapping label with text.
func wrappedLabel(text string) *widget.Label {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	return l
}

// BuildWizardPasswords asks for the file password and the identity's own
// password, both new: together they open the identity's slot.
func BuildWizardPasswords(a fyne.App, st *appstate.State) fyne.CanvasObject {
	fileIntro := wrappedLabel(i18n.T("wizard.file_password_intro"))
	file1, fileStrength, file2 := newPasswordFields(i18n.T("android.password_file_prompt"))
	idIntro := wrappedLabel(i18n.T("wizard.identity_password_intro"))
	id1, idStrength, id2 := newPasswordFields(i18n.T("android.password_identity_prompt"))
	errLabel := newErrLabel()

	next := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		if msg := checkNewPassword(file1.Text, file2.Text, "wizard.err_empty_keystore_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		if msg := checkNewPassword(id1.Text, id2.Text, "wizard.err_empty_keystore_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		st.Draft.PasswordFile = file1.Text
		st.Draft.PasswordIdentity = id1.Text
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardDuress(a, st) })
	})

	return container.NewVScroll(container.NewVBox(
		fileIntro, file1, fileStrength, file2,
		widget.NewSeparator(),
		idIntro, id1, idStrength, id2,
		errLabel, hug(next),
	))
}

// BuildWizardDevice asks for the device name, then the device network
// password, which must differ from the file, identity and decoy
// passwords, also after a restore: a restored device is a new device.
func BuildWizardDevice(a fyne.App, st *appstate.State) fyne.CanvasObject {
	intro := wrappedLabel(i18n.T("android.wizard_net_password_intro"))
	net1, netStrength, net2 := newPasswordFields(i18n.T("android.net_password_prompt"))
	// The proposed name, the phone's model, shown and editable, as the
	// desktop's [default: …]; an emptied field takes it again.
	proposed := termuxenv.DeviceModel()
	if proposed == "" {
		proposed = i18n.T("wizard.device_label_default_fallback")
	}
	label := widget.NewEntry()
	label.SetPlaceHolder(i18n.T("android.device_label_prompt"))
	label.SetText(proposed)
	errLabel := newErrLabel()

	next := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		errLabel.SetText("")
		d := st.Draft
		if msg := checkNewPassword(net1.Text, net2.Text, "wizard.err_empty_net_password"); msg != "" {
			errLabel.SetText(msg)
			return
		}
		if net1.Text == d.PasswordFile || net1.Text == d.PasswordIdentity || net1.Text == d.DuressPassword {
			errLabel.SetText(i18n.T("keystore.err_net_password_reused"))
			return
		}
		d.NetPassword = net1.Text
		d.DeviceLabel = strings.TrimSpace(label.Text)
		if d.DeviceLabel == "" {
			d.DeviceLabel = proposed
		}
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardDone(a, st) })
	})

	return container.NewVScroll(container.NewVBox(label, widget.NewSeparator(), intro, net1, netStrength, net2, errLabel, hug(next)))
}

// labelText adapts a terminal prompt to a label: no trailing ":", which
// only a terminal prompt waiting for input right after it needs.
func labelText(prompt string) string {
	return strings.TrimSuffix(strings.TrimSpace(prompt), ":")
}
