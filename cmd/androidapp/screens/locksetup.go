package screens

import (
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
)

// BuildLockSetup walks through the 4 steps that set (or replace) the
// interface lock PIN together with its duress variant, as the desktop
// /sec-lock-pin flow: new PIN, confirmation, duress character, insertion
// position. Every step uses the same randomized keypad as the lock screen.
func BuildLockSetup(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.lock_setup_help"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.lock_setup_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	promptLabel := widget.NewLabel("")
	promptLabel.Wrapping = fyne.TextWrapWord
	promptLabel.Alignment = fyne.TextAlignCenter
	bufLabel := widget.NewLabel("")
	bufLabel.Wrapping = fyne.TextWrapWord
	bufLabel.Alignment = fyne.TextAlignCenter
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	padHolder := container.NewVBox()

	const (
		stepNewPIN = iota
		stepConfirmPIN
		stepMarker
		stepPosition
	)
	step := stepNewPIN
	buf := ""
	var pin, marker string

	updateBuf := func() {
		bufLabel.SetText(strings.Repeat("*", len([]rune(buf))))
	}

	var renderStep func()
	var handleSubmit func()

	handleSubmit = func() {
		errLabel.SetText("")
		switch step {
		case stepNewPIN:
			if len([]rune(buf)) < 4 {
				errLabel.SetText(i18n.T("tui.err_lock_pin_too_short"))
				buf = ""
				renderStep()
				return
			}
			if buf == st.Session.PasswordIdentity {
				errLabel.SetText(i18n.T("tui.lock_same_as_real_cancelled"))
				buf = ""
				renderStep()
				return
			}
			pin = buf
			buf = ""
			step = stepConfirmPIN
			renderStep()
		case stepConfirmPIN:
			if buf != pin {
				errLabel.SetText(i18n.T("android.err_password_mismatch"))
				buf = ""
				pin = ""
				step = stepNewPIN
				renderStep()
				return
			}
			buf = ""
			step = stepMarker
			renderStep()
		case stepPosition:
			pos, err := strconv.Atoi(buf)
			if err != nil || pos < 0 || pos > len([]rune(pin)) {
				errLabel.SetText(i18n.T("tui.err_lock_duress_position_invalid"))
				buf = ""
				renderStep()
				return
			}
			if err := security.SetLockSecret(st, pin, marker, pos); err != nil {
				errLabel.SetText(err.Error())
				buf = ""
				step = stepNewPIN
				pin, marker = "", ""
				renderStep()
				return
			}
			st.AppendConsoleEvent(i18n.T("tui.lock_set"))
			st.Nav.Pop()
		}
	}

	renderStep = func() {
		updateBuf()
		order := randomDigitOrder()
		switch step {
		case stepNewPIN:
			promptLabel.SetText(labelText(i18n.T("tui.lock_prompt_new_pin")))
			padHolder.Objects = []fyne.CanvasObject{bufLabel, errLabel, buildNumericKeypad(order,
				func(d int) { buf += strconv.Itoa(d); updateBuf() },
				func() {
					if r := []rune(buf); len(r) > 0 {
						buf = string(r[:len(r)-1])
					}
					updateBuf()
				},
				handleSubmit,
			)}
		case stepConfirmPIN:
			promptLabel.SetText(labelText(i18n.T("tui.lock_prompt_confirm_pin")))
			padHolder.Objects = []fyne.CanvasObject{bufLabel, errLabel, buildNumericKeypad(order,
				func(d int) { buf += strconv.Itoa(d); updateBuf() },
				func() {
					if r := []rune(buf); len(r) > 0 {
						buf = string(r[:len(r)-1])
					}
					updateBuf()
				},
				handleSubmit,
			)}
		case stepMarker:
			// A single digit: the tap itself advances to the next step, no
			// backspace/submit to handle here.
			promptLabel.SetText(labelText(i18n.T("tui.lock_prompt_duress_marker")))
			padHolder.Objects = []fyne.CanvasObject{errLabel, buildNumericKeypad(order,
				func(d int) {
					marker = strconv.Itoa(d)
					buf = ""
					step = stepPosition
					renderStep()
				},
				func() {},
				func() {},
			)}
		case stepPosition:
			promptLabel.SetText(labelText(i18n.T("tui.lock_prompt_duress_position")))
			padHolder.Objects = []fyne.CanvasObject{bufLabel, errLabel, buildNumericKeypad(order,
				func(d int) { buf += strconv.Itoa(d); updateBuf() },
				func() {
					if r := []rune(buf); len(r) > 0 {
						buf = string(r[:len(r)-1])
					}
					updateBuf()
				},
				handleSubmit,
			)}
		}
		padHolder.Refresh()
	}

	renderStep()

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		promptLabel,
		padHolder,
	))
}
