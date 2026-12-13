package screens

import (
	"errors"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// BuildBackup shows the current identity's 24 words and exports the full
// backup (equivalent of runBackup): an encrypted .bin file through the
// native picker, or an animated QR. The backup carries an invitation for
// the devices that may be born from it, authorized with this device's
// network password.
func BuildBackup(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_backup"))
	title := widget.NewLabel(i18n.T("android.backup_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	wordsLabel := widget.NewLabel("")
	wordsLabel.Wrapping = fyne.TextWrapWord
	wordsLabel.TextStyle = fyne.TextStyle{Monospace: true}
	var mnemonicText string
	if words, err := st.KS.Mnemonic(); err == nil {
		mnemonicText = strings.Join(words, " ")
		wordsLabel.SetText(strings.Join(words, "  "))
	} else {
		errLabel.SetText(err.Error())
	}

	// They do not stay in clear past this page: on leaving (back button)
	// mnemonicText/wordsLabel are cleared at once, as model.backupWords on
	// desktop.
	back := widget.NewButton("<", func() {
		mnemonicText = ""
		wordsLabel.SetText("")
		st.Nav.Pop()
	})

	// No save to file: the 24 words are the plaintext master seed, never
	// written to any digital medium. As on desktop, where they stay only on
	// screen for transcription on paper (there is no text export of the
	// mnemonic, only the encrypted .bin backup), a "Copy" button is the only
	// way out of the screen.
	copyWordsBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy")), func() {
		fyne.CurrentApp().Clipboard().SetContent(mnemonicText)
	})

	// The identity's name in the backup file's name, proposed from the
	// last backup (keystore.BackupFileName).
	backupNameLabel := widget.NewLabel(i18n.T("tui.backup_name_title"))
	backupNameLabel.Wrapping = fyne.TextWrapWord
	backupName := widget.NewEntry()
	backupName.SetPlaceHolder(i18n.T("tui.backup_name_title"))
	backupName.SetText(st.Session.BackupNameDefault())

	netPwd := widget.NewPasswordEntry()
	netPwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))

	// invite returns the invitation the backup carries, authorized with
	// this device's network password, which also signs the sibling
	// entries. A decoy session
	// asks the same and carries none. ok is false after an error shown in
	// errLabel.
	invite := func() (inv *keystore.Invite, ok bool) {
		errLabel.SetText("")
		if st.KS.IsDuress {
			return nil, true
		}
		i, err := st.Session.NewInvite(netPwd.Text)
		if errors.Is(err, keystore.ErrNetPassword) {
			errLabel.SetText(i18n.T("tui.err_net_password_wrong"))
			return nil, false
		}
		if err != nil {
			errLabel.SetText(i18n.T("backup.err_backup", err))
			return nil, false
		}
		if err := st.Session.AnnounceInvite(st.KsPath, i); err != nil {
			errLabel.SetText(i18n.T("backup.err_backup", err))
			return nil, false
		}
		if st.Device != nil {
			st.Device.Wake()
		}
		if labels, err := st.Session.SignSiblings(st.KsPath, netPwd.Text); err == nil && len(labels) > 0 {
			st.AppendConsoleEvent(i18n.T("tui.siblings_signed", strings.Join(labels, ", ")))
		}
		netPwd.SetText("")
		return &i, true
	}

	exportFileBtn := widget.NewButton(wb(st.Win, i18n.T("android.backup_export_file")), func() {
		inv, ok := invite()
		if !ok {
			return
		}
		data, err := st.Session.ExportBackupFile(inv)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		name := backupName.Text
		if strings.TrimSpace(name) == "" {
			name = st.Session.BackupNameDefault()
		}
		name = keystore.SanitizeBackupName(name)
		backupName.SetText(name)
		if err := st.Session.SaveBackupName(st.KsPath, name); err != nil {
			ShowCopyableError(err, st)
			return
		}
		saveToFile(st, keystore.BackupFileName(time.Now(), name), data)
	})

	showQRAnimatedBtn := widget.NewButton(wb(st.Win, i18n.T("android.backup_show_qr_animated")), func() {
		inv, ok := invite()
		if !ok {
			return
		}
		data, err := st.Session.ExportQRAnimated(inv)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		st.Nav.Push(func() fyne.CanvasObject {
			return buildQRSendAnimationRaw(st, i18n.T("android.backup_qr_animated_title"), data)
		})
	})

	hintLabel := widget.NewLabel(i18n.T("android.backup_write_down_hint"))
	hintLabel.Wrapping = fyne.TextWrapWord
	// Page "⋮" menu BEFORE "<", leftmost.
	content := container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title,
		hintLabel,
		wordsLabel,
		hug(copyWordsBtn),
		errLabel,
		widget.NewSeparator(),
		netPwd,
		backupNameLabel,
		backupName,
		hug(exportFileBtn),
		hug(showQRAnimatedBtn),
	)
	return container.NewVScroll(content)
}
