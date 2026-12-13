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
// cmd/main.go. Yes: with origin, whether the device that made the backup
// still exists, then its network password joins this device to its
// siblings (skippable); a device no longer there skips it. No: the
// questions on the state of the identity's devices come once the
// contacts have answered. Then next.
func buildRestoreDevices(st *appstate.State, ks *keystore.Keystore, origin bool, next func(toConfirm, joined bool)) fyne.CanvasObject {
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	question := widget.NewLabel(strings.TrimSpace(i18n.T("restore.still_have_device")))
	question.Wrapping = fyne.TextWrapWord
	question.TextStyle = fyne.TextStyle{Bold: true}

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	originBox := container.NewVBox()
	originBox.Hide()
	if label, ok := ks.BackupOrigin(); ok && origin {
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
			next(true, true)
		})
		skip := widget.NewButton(wb(st.Win, i18n.T("android.restore_origin_skip")), func() {
			st.AppendConsoleEvent(i18n.T("restore.origin_skipped"))
			next(true, false)
		})
		passBox := container.NewVBox(intro, pwd, hug(join), hug(skip))
		passBox.Hide()
		exists := widget.NewLabel(fmt.Sprintf(i18n.T("restore.origin_exists"), label))
		exists.Wrapping = fyne.TextWrapWord
		exists.TextStyle = fyne.TextStyle{Bold: true}
		var existsYes, existsNo *widget.Button
		existsYes = widget.NewButton(wb(st.Win, i18n.T("android.yes")), func() {
			existsYes.Hide()
			existsNo.Hide()
			passBox.Show()
		})
		existsNo = widget.NewButton(wb(st.Win, i18n.T("android.no")), func() { next(true, false) })
		originBox.Add(exists)
		originBox.Add(hug(existsYes))
		originBox.Add(hug(existsNo))
		originBox.Add(passBox)
	}

	var yes, no *widget.Button
	yes = widget.NewButton(wb(st.Win, i18n.T("android.restore_still_have_yes")), func() {
		ks.RestoredWithOthers()
		if len(originBox.Objects) == 0 {
			next(true, false)
			return
		}
		yes.Hide()
		no.Hide()
		originBox.Show()
	})
	no = widget.NewButton(wb(st.Win, i18n.T("android.restore_still_have_no")), func() {
		ks.RestoredAllLost()
		st.AppendConsoleEvent(i18n.T("restore.all_lost_note"))
		next(false, false)
	})
	content := container.NewVBox(hug(back), question, hug(yes), hug(no), errLabel, originBox)
	return container.NewVScroll(content)
}
