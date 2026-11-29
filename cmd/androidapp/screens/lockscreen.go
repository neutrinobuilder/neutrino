package screens

import (
	"crypto/rand"
	"math/big"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// randomDigitOrder returns a random permutation of the digits 0-9: the
// numeric keypad lays the digits out in a different order at EVERY
// showing, so whoever only sees the POSITION tapped (not the symbol, e.g.
// from an angle or a low-resolution video) cannot work out the PIN from a
// single observed unlock. crypto/rand (math/rand is not used, not even for
// the Fisher-Yates index): sensitive material gets no weaker generator.
func randomDigitOrder() [10]int {
	var order [10]int
	for i := range order {
		order[i] = i
	}
	for i := len(order) - 1; i > 0; i-- {
		j := i
		if jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1))); err == nil {
			j = int(jBig.Int64())
		}
		order[i], order[j] = order[j], order[i]
	}
	return order
}

// buildNumericKeypad draws a 3x4 grid: the 10 digits in the given order
// (permuted at each call by randomDigitOrder) plus two keys at a FIXED
// position, backspace and confirm, never part of the secret and always
// recognizable. bordered() (not hug()): here even stretching of the cells
// is the goal (a wide tap area, as on any keypad).
func buildNumericKeypad(order [10]int, onDigit func(d int), onBackspace func(), onSubmit func()) fyne.CanvasObject {
	grid := container.NewGridWithColumns(3)
	for _, d := range order {
		digit := d
		grid.Add(bordered(widget.NewButton(strconv.Itoa(digit), func() { onDigit(digit) })))
	}
	grid.Add(bordered(widget.NewButton("⌫", onBackspace)))
	grid.Add(bordered(widget.NewButton("OK", onSubmit)))
	return grid
}

// BuildLockScreen builds the interface lock screen, the only thing on
// screen until the right secret is given, as on desktop: the
// identity password (password field) always unlocks, the optional PIN
// (randomized keypad, KS.CheckLockSecret) too. The PIN's duress variant
// and the decoy identity's password run NukeExpress.
func BuildLockScreen(a fyne.App, st *appstate.State) fyne.CanvasObject {
	buf := ""

	promptLabel := widget.NewLabel(i18n.T("android.lock_prompt"))
	promptLabel.Wrapping = fyne.TextWrapWord
	promptLabel.Alignment = fyne.TextAlignCenter
	bufLabel := widget.NewLabel("")
	bufLabel.Wrapping = fyne.TextWrapWord
	bufLabel.Alignment = fyne.TextAlignCenter
	errLabel := newAutoHideLabel()
	errLabel.Alignment = fyne.TextAlignCenter
	errLabel.Wrapping = fyne.TextWrapWord

	content := container.NewVBox()

	updateBuf := func() {
		bufLabel.SetText(strings.Repeat("*", len([]rune(buf))))
	}

	pwEntry := widget.NewPasswordEntry()
	pwEntry.SetPlaceHolder(i18n.T("android.lock_password_placeholder"))

	finishUnlock := func() {
		buf = ""
		updateBuf()
		pwEntry.SetText("")
		errLabel.SetText("")
		st.Unlock()
		st.Nav.HideLockOverlay()
	}

	triggerDuressWipe := func() {
		buf = ""
		updateBuf()
		pwEntry.SetText("")
		errLabel.SetText("")
		NukeExpress(a, st, keystore.SelfReasonDuress)
	}

	var rebuildPad func()

	// check runs the desktop order: PIN (or its duress variant), identity
	// password, decoy identity password.
	check := func(candidate string) {
		if st.KS != nil {
			switch st.KS.CheckLockSecret(candidate) {
			case keystore.LockCheckOK:
				finishUnlock()
				return
			case keystore.LockCheckDuress:
				triggerDuressWipe()
				return
			}
		}
		if st.Session != nil && candidate != "" && candidate == st.Session.PasswordIdentity {
			finishUnlock()
			return
		}
		if st.Session != nil && st.Session.CandidateIsDuressPassword(candidate) {
			triggerDuressWipe()
			return
		}
		errLabel.SetText(i18n.T("tui.interface_lock_wrong_secret"))
		buf = ""
		updateBuf()
		pwEntry.SetText("")
		rebuildPad()
	}
	submit := func() { check(buf) }
	pwEntry.OnSubmitted = func(text string) { check(text) }
	unlockBtn := widget.NewButton(wb(st.Win, i18n.T("android.lock_unlock_button")), func() { check(pwEntry.Text) })

	rebuildPad = func() {
		order := randomDigitOrder()
		pad := buildNumericKeypad(order,
			func(d int) {
				buf += strconv.Itoa(d)
				updateBuf()
			},
			func() {
				r := []rune(buf)
				if len(r) > 0 {
					buf = string(r[:len(r)-1])
				}
				updateBuf()
			},
			submit,
		)
		content.Objects = []fyne.CanvasObject{promptLabel, pwEntry, hug(unlockBtn), errLabel, widget.NewSeparator(), bufLabel, pad}
		content.Refresh()
	}

	rebuildPad()

	return container.NewVScroll(content)
}
