package screens

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/camera"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/qroptical"
)

// BuildRestore restores an identity from its 24 words (equivalent of
// runRestore), with the same three sources as on desktop: identity only
// (ImportFromMnemonic and a username, empty address book), the full
// backup from a .bin file, or from an animated QR (ImportFromBackupFile).
// The new file is then created by the wizard's password steps.
func BuildRestore(a fyne.App, st *appstate.State) fyne.CanvasObject {
	return buildRestoreSource(st, func(ks *keystore.Keystore) {
		st.Nav.Push(func() fyne.CanvasObject { return buildWizardRestoreDevices(a, st, ks) })
	})
}

// buildWizardRestoreDevices is buildRestoreDevices for a new file: the
// backup's origin may bring this device into its network, then the
// wizard's password steps.
func buildWizardRestoreDevices(a fyne.App, st *appstate.State, ks *keystore.Keystore) fyne.CanvasObject {
	return buildRestoreDevices(st, ks, true, func(toConfirm, joined bool) {
		st.Draft = &appstate.WizardDraft{KS: ks, ToConfirm: toConfirm, Joined: joined}
		st.Nav.Push(func() fyne.CanvasObject { return BuildWizardPasswords(a, st) })
	})
}

// buildRestoreSource asks the 24 words and the backup source, and hands
// the rebuilt identity to proceed.
func buildRestoreSource(st *appstate.State, proceed func(ks *keystore.Keystore)) fyne.CanvasObject {
	title := widget.NewLabel(i18n.T("android.restore_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	back := widget.NewButton("<", func() { st.Nav.Pop() })

	words := widget.NewMultiLineEntry()
	words.Wrapping = fyne.TextWrapWord
	words.SetMinRowsVisible(4)
	words.SetPlaceHolder(i18n.T("android.restore_words_prompt"))

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	parseWords := func() ([]string, bool) {
		errLabel.SetText("")
		w := strings.Fields(words.Text)
		if len(w) != 24 {
			errLabel.SetText(fmt.Sprintf(i18n.T("android.err_need_24_words"), len(w)))
			return nil, false
		}
		return w, true
	}

	// ── Identity only ──
	username := widget.NewEntry()
	username.SetPlaceHolder(i18n.T("android.username_prompt"))
	identityOnlyBtn := widget.NewButton(wb(st.Win, i18n.T("android.restore_identity_only")), func() {
		w, ok := parseWords()
		if !ok {
			return
		}
		if username.Text == "" {
			errLabel.SetText(i18n.T("wizard.err_username_required"))
			return
		}
		ks, err := keystore.ImportFromMnemonic(w, username.Text)
		if err != nil {
			errLabel.SetText(err.Error())
			return
		}
		proceed(ks)
	})

	// ── Full backup from a .bin file ──
	fileBtn := widget.NewButton(wb(st.Win, i18n.T("android.restore_from_file")), func() {
		w, ok := parseWords()
		if !ok {
			return
		}
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			data, readErr := io.ReadAll(reader)
			fyne.Do(func() {
				if readErr != nil {
					errLabel.SetText(readErr.Error())
					return
				}
				ks, impErr := keystore.ImportFromBackupFile(w, data)
				if impErr != nil {
					errLabel.SetText(impErr.Error())
					return
				}
				proceed(ks)
			})
		}, st.Win)
	})

	// ── Full backup via animated QR (camera) ──
	qrAnimatedBtn := widget.NewButton(wb(st.Win, i18n.T("android.restore_from_qr_animated")), func() {
		w, ok := parseWords()
		if !ok {
			return
		}
		startQRReceiveRaw(st.Config.QRScanTimeoutDuration(), func(recv *qroptical.Receiver, scanErr error) {
			if !recv.Done() {
				if errors.Is(scanErr, camera.ErrCancelled) {
					return
				}
				errLabel.SetText(i18n.T("android.err_qr_receive_incomplete"))
				return
			}
			ks, impErr := keystore.ImportFromBackupFile(w, recv.Bytes())
			if impErr != nil {
				errLabel.SetText(impErr.Error())
				return
			}
			proceed(ks)
		})
	})

	identityOnlyTitle := widget.NewLabel(i18n.T("android.restore_identity_only_title"))
	identityOnlyTitle.Wrapping = fyne.TextWrapWord
	fullTitle := widget.NewLabel(i18n.T("android.restore_full_title"))
	fullTitle.Wrapping = fyne.TextWrapWord

	content := container.NewVBox(
		hug(back),
		title,
		words,
		errLabel,
		widget.NewSeparator(),
		identityOnlyTitle,
		username, hug(identityOnlyBtn),
		widget.NewSeparator(),
		fullTitle,
		hug(fileBtn),
		hug(qrAnimatedBtn),
	)
	return container.NewVScroll(content)
}
