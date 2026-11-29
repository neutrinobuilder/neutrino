package screens

import (
	"errors"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// buildRestoreDevices asks, after the words and the backup, whether
// another device of the identity is left, as askRestoreDevices in
// cmd/main.go. Yes: the network password of the device that made the
// backup joins this device to its siblings (skippable). No: the
// questions on the state of the identity's devices come once the
// contacts have answered. Then the wizard's password steps.
func buildRestoreDevices(a fyne.App, st *appstate.State, ks *keystore.Keystore) fyne.CanvasObject {
	next := func() {
		st.Draft = &appstate.WizardDraft{KS: ks}
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardPasswords(a, st) })
	}
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	question := widget.NewLabel(strings.TrimSpace(i18n.T("restore.still_have_device")))
	question.Wrapping = fyne.TextWrapWord
	question.TextStyle = fyne.TextStyle{Bold: true}

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	originBox := container.NewVBox()
	originBox.Hide()
	if label, ok := ks.BackupOrigin(); ok {
		intro := widget.NewLabel(fmt.Sprintf(i18n.T("restore.origin_net_password_intro"), label))
		intro.Wrapping = fyne.TextWrapWord
		pwd := widget.NewPasswordEntry()
		pwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))
		join := widget.NewButton(wb(st.Win, i18n.T("android.restore_origin_join")), func() {
			err := ks.OpenBackupInvite(pwd.Text)
			pwd.SetText("")
			if errors.Is(err, keystore.ErrNetPassword) {
				errLabel.SetText(i18n.T("tui.err_net_password_wrong"))
				return
			}
			next()
		})
		skip := widget.NewButton(wb(st.Win, i18n.T("android.restore_origin_skip")), func() {
			st.AppendConsoleEvent(i18n.T("restore.origin_skipped"))
			next()
		})
		originBox.Add(intro)
		originBox.Add(pwd)
		originBox.Add(hug(join))
		originBox.Add(hug(skip))
	}

	var yes, no *widget.Button
	yes = widget.NewButton(wb(st.Win, i18n.T("android.restore_still_have_yes")), func() {
		if len(originBox.Objects) == 0 {
			next()
			return
		}
		yes.Hide()
		no.Hide()
		originBox.Show()
	})
	no = widget.NewButton(wb(st.Win, i18n.T("android.restore_still_have_no")), func() {
		ks.RestoredAllLost()
		st.AppendConsoleEvent(i18n.T("restore.all_lost_note"))
		next()
	})
	content := container.NewVBox(hug(back), question, hug(yes), hug(no), errLabel, originBox)
	return container.NewVScroll(content)
}
