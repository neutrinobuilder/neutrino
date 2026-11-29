package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// BuildUnlock opens an existing keystore (every start after the first):
// the file password and the identity password together select the slot,
// real or decoy, with the same outcome for a wrong combination. Opening
// the decoy immediately overwrites every other slot of the file
// (ObliterateOtherSlotsAndWrite) before the session continues on it.
func BuildUnlock(a fyne.App, st *appstate.State) fyne.CanvasObject {
	title := widget.NewLabel(i18n.T("android.unlock_title"))
	title.Wrapping = fyne.TextWrapWord

	pwdFile := widget.NewPasswordEntry()
	pwdFile.SetPlaceHolder(i18n.T("android.password_file_prompt"))
	pwd := widget.NewPasswordEntry()
	pwd.SetPlaceHolder(i18n.T("android.password_identity_prompt"))
	// Focus on the first password field when the app opens, so keys typed on
	// a keyboard reach it without a tap. A direct fyne.Do is not enough when
	// this is the FIRST screen: main.go builds BuildUnlock through st.Nav.Push
	// BEFORE w.ShowAndRun(), when Fyne's mobile driver still runs fyne.Do
	// synchronously (before Navigator.show calls SetContent), and
	// Canvas().Focus()/showVirtualKeyboard silently abort until the app is
	// running ("Cannot show keyboard before app is running",
	// internal/driver/mobile/keyboard.go). st.RunOnceStarted defers the call
	// until the loop has started (main.go: a.Lifecycle().SetOnStarted); on
	// later openings of this screen it runs fn at once.
	st.RunOnceStarted(func() { st.Win.Canvas().Focus(pwdFile) })

	errLabel := newErrLabel()

	var unlockBtn *widget.Button
	unlockBtn = widget.NewButton(wb(st.Win, i18n.T("android.unlock")), func() {
		errLabel.SetText("")
		passwordFile, passwordIdentity := pwdFile.Text, pwd.Text
		// LoadAndUnlock runs Argon2id against the slots: off the UI goroutine.
		unlockBtn.Disable()
		go func() {
			session, ok, err := keystore.LoadAndUnlock(st.KsPath, passwordFile, passwordIdentity)
			if err == nil && ok && session.Identity.IsDuress {
				_ = session.ObliterateOtherSlotsAndWrite(st.KsPath)
			}
			fyne.Do(func() {
				unlockBtn.Enable()
				// After a refusal the focus goes back to the first field, as
				// when the screen opens (tapping "Unlock" took it away).
				if err != nil {
					errLabel.SetText(i18n.T("cli.err_open_keystore", err))
					st.Win.Canvas().Focus(pwdFile)
					return
				}
				if !ok {
					errLabel.SetText(i18n.T("cli.err_open_keystore", i18n.T("keystore.err_wrong_password")))
					st.Win.Canvas().Focus(pwdFile)
					return
				}
				openSession(a, st, session)
				st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(a, st) })
			})
		}()
	})
	pwdFile.OnSubmitted = func(string) { st.Win.Canvas().Focus(pwd) }
	pwd.OnSubmitted = func(string) { unlockBtn.OnTapped() }

	return container.NewVScroll(container.NewVBox(title, pwdFile, pwd, errLabel, hug(unlockBtn)))
}
