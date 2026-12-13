package screens

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// IndoorSyncName is the indoor sync as the app names it in the guides.
func IndoorSyncName() string { return `"` + i18n.T("android.indoor_sync_button") + `"` }

// ConfirmName is the confirmation of a device as the app names it in
// the guides.
func ConfirmName() string { return `"` + i18n.T("android.confirm_title") + `"` }

// errIndoorCodeCancelled ends the wait for a code the user did not type.
var errIndoorCodeCancelled = errors.New("cancelled")

// indoorCodePrompts shows and asks the code of a device to confirm in
// an indoor sync, from the sync's goroutine; close ends the waits and
// hides what is still shown.
type indoorCodePrompts struct {
	st   *appstate.State
	mu   sync.Mutex
	done chan struct{}
	open []dialog.Dialog
	// shown is the code of this device shown in this sync, repeated in
	// the dialog asking the other device's code.
	shown string
}

func newIndoorCodePrompts(st *appstate.State) *indoorCodePrompts {
	return &indoorCodePrompts{st: st, done: make(chan struct{})}
}

func (c *indoorCodePrompts) prompts() devicenet.IndoorPrompts {
	return devicenet.IndoorPrompts{ShowCode: c.show, AskCode: c.ask}
}

func (c *indoorCodePrompts) keep(d dialog.Dialog) {
	c.mu.Lock()
	c.open = append(c.open, d)
	c.mu.Unlock()
}

// show shows the code of this device, to type on the other one.
func (c *indoorCodePrompts) show(code string) {
	c.mu.Lock()
	c.shown = code
	c.mu.Unlock()
	fyne.Do(func() {
		var d *dialog.CustomDialog
		back := widget.NewButton("<", func() { d.Hide() })
		body := leftAlignedMessage(fmt.Sprintf(i18n.T("tui.indoor_code_shown"), code) + "\n\n" + i18n.T("android.indoor_code_shown_hint"))
		d = dialog.NewCustomWithoutButtons(i18n.T("android.confirm_title"), armAfterBlock(container.NewBorder(hug(back), nil, nil, nil, body), back), c.st.Win)
		c.keep(d)
		d.Show()
	})
}

// ask asks the code shown on the device named label; wrong reports the
// previous one did not match.
func (c *indoorCodePrompts) ask(label string, wrong bool) (string, error) {
	reply := make(chan string, 1)
	fyne.Do(func() {
		if wrong {
			c.st.AppendConsoleError(i18n.T("tui.err_confirm_code_wrong"))
		}
		prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.confirm_code_prompt"), label))
		prompt.Wrapping = fyne.TextWrapWord
		code := widget.NewEntry()
		warning := widget.NewLabel(i18n.T("tui.confirm_code_warning"))
		warning.Wrapping = fyne.TextWrapWord
		content := container.NewVBox(prompt, code)
		c.mu.Lock()
		shown := c.shown
		c.mu.Unlock()
		if shown != "" {
			mine := widget.NewLabel(fmt.Sprintf(i18n.T("tui.indoor_code_shown"), shown))
			mine.Wrapping = fyne.TextWrapWord
			content = container.NewVBox(mine, prompt, code)
		}
		if wrong {
			bad := widget.NewLabel(i18n.T("tui.err_confirm_code_wrong"))
			bad.Wrapping = fyne.TextWrapWord
			bad.Importance = widget.DangerImportance
			content.Add(bad)
		}
		content.Add(warning)
		d := dialog.NewCustomConfirm(i18n.T("android.confirm_title"), i18n.T("android.ok"), i18n.T("android.cancel"), content, func(ok bool) {
			if !ok {
				reply <- ""
				return
			}
			reply <- strings.TrimSpace(code.Text)
		}, c.st.Win)
		c.keep(d)
		d.Show()
	})
	select {
	case typed := <-reply:
		if typed == "" {
			return "", errIndoorCodeCancelled
		}
		return typed, nil
	case <-c.done:
		return "", errIndoorCodeCancelled
	}
}

// close ends the waits and hides the dialogs still shown.
func (c *indoorCodePrompts) close() {
	close(c.done)
	c.mu.Lock()
	open := c.open
	c.open = nil
	c.mu.Unlock()
	fyne.Do(func() {
		for _, d := range open {
			d.Hide()
		}
	})
}

// indoorSyncControls are the network password, the button starting an
// indoor (LAN) sync with another device of the identity and its outcome:
// on the devices page and on the page before connecting, where Tor/I2P
// have not started yet.
func indoorSyncControls(st *appstate.State) fyne.CanvasObject {
	indoorSyncStatus := newAutoHideLabel()
	indoorSyncStatus.Wrapping = fyne.TextWrapWord
	indoorSyncPwd := widget.NewPasswordEntry()
	indoorSyncPwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))
	indoorSyncBtn := widget.NewButton(wb(st.Win, i18n.T("android.indoor_sync_button")), nil)
	indoorSyncBtn.OnTapped = func() {
		password := indoorSyncPwd.Text
		indoorSyncPwd.SetText("")
		indoorSyncBtn.Disable()
		indoorSyncStatus.SetText(i18n.T("tui.indoor_sync_started"))
		st.AppendConsoleEvent(i18n.T("tui.indoor_sync_started"))
		go func() {
			ctx, cancel := context.WithTimeout(st.Ctx, 90*time.Second)
			defer cancel()
			codes := newIndoorCodePrompts(st)
			outcome, err := security.RunIndoorSync(ctx, st, password, codes.prompts())
			codes.close()
			fyne.Do(func() {
				indoorSyncBtn.Enable()
				// The outcome goes to the Console as well: it stays there
				// once this page is left, as on the desktop.
				var line string
				switch {
				case errors.Is(err, keystore.ErrNetPassword):
					line = i18n.T("tui.err_net_password_wrong")
				case err != nil:
					line = devicenet.IndoorErrorLine(err, IndoorSyncName())
				}
				if line != "" {
					indoorSyncStatus.SetText(line)
					st.AppendConsoleError(line)
					return
				}
				line = devicenet.IndoorOutcomeLine(outcome, IndoorSyncName(), ConfirmName())
				indoorSyncStatus.SetText(line)
				st.AppendConsoleEvent(line)
				if outcome.Result == devicenet.IndoorConfirmedPeer || outcome.Result == devicenet.IndoorConfirmedHere {
					showInfo(i18n.T("android.confirm_title"), line, st.Win)
				}
			})
		}()
	}

	return container.NewVBox(indoorSyncPwd, hug(indoorSyncBtn), indoorSyncStatus)
}
