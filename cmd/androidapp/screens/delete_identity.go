package screens

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// leaveTimeout bounds the delivery of the identity's last update to the
// siblings, as on desktop, and the rescue pod's time on the session's
// network; what is not delivered stays queued in the devices section,
// or in the pod.
const leaveTimeout = 30 * time.Second

// BuildDeleteIdentity is /sec-del-local-identity: the page states what
// the deletion does, with the only-device warning; the identity password
// confirms it, and for the file's last identity a further confirmation.
func BuildDeleteIdentity(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_del_identity"))
	title := widget.NewLabel(i18n.T("android.del_identity_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	status := st.Session.LocalIdentityStatus()
	text := i18n.T("tui.del_identity_confirm")
	if status.OnlyDevice {
		text += "\n\n" + i18n.T("tui.del_identity_only_device")
	}
	warning := widget.NewLabel(text)
	warning.Wrapping = fyne.TextWrapWord

	pwd := widget.NewPasswordEntry()
	pwd.SetPlaceHolder(i18n.T("android.lock_password_placeholder"))

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	var running atomic.Bool
	run := func() {
		if !running.CompareAndSwap(false, true) {
			return
		}
		go func() {
			if err := deleteLocalIdentity(a, st, status); err != nil {
				fyne.Do(func() { errLabel.SetText(err.Error()) })
				running.Store(false)
			}
		}()
	}
	goBtn := widget.NewButton(wb(st.Win, i18n.T("android.del_identity_button")), func() {
		if st.Session == nil || !st.Session.VerifyPasswordIdentity(pwd.Text) {
			pwd.SetText("")
			errLabel.SetText(i18n.T("tui.del_identity_wrong_password"))
			return
		}
		pwd.SetText("")
		if !status.Last {
			run()
			return
		}
		showConfirm(i18n.T("android.del_identity_title"), i18n.T("tui.del_identity_last_confirm"), func(ok bool) {
			if ok {
				run()
			}
		}, st.Win)
	})

	backRow := container.NewHBox(hug(generalPageMenuButton(st)), hug(back))
	return container.NewVScroll(container.NewVBox(backRow, title, warning, pwd, errLabel, hug(goBtn)))
}

// deleteLocalIdentity deletes the open identity from this device, as on
// desktop. While the network is up: this device revokes itself in the
// identity, the siblings hosting it get the revocation with its state,
// the rescue pod carries it to every device of the contacts; for the
// file's last identity the self-alert takes this device out of the
// sibling network. Then the session closes (closeSession), the slot is
// overwritten and goes back to the growth pool, and the session ends at
// the unlock screen; for the file's last identity every file of the app
// is wiped, back to the first run. The rescue pod keeps retrying on the
// network of the next session. The decoy session is always the file's
// last identity, with nothing to revoke: every slot is overwritten
// before the wipe (wipeAndReset).
func deleteLocalIdentity(a fyne.App, st *appstate.State, status keystore.LocalIdentityStatus) error {
	u := st.Session
	if !u.Identity.IsDuress {
		snap := security.RescuePodSnapshot(st)
		if dc := st.Device; dc != nil {
			if status.Last {
				if sa, ok := dc.PrepareSelfAlert(keystore.SelfReasonDeleted); ok {
					snap.SelfAlert = dc.PodSelfAlert(sa)
				}
			} else {
				if err := u.SaveSlot(st.KsPath); err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), leaveTimeout)
				dc.LeaveIdentity(ctx)
				cancel()
			}
		}
		// The network stops with the session: the pod gets up to
		// leaveTimeout on it, then goes on with the next session's.
		select {
		case <-security.StartRescuePod(st, snap):
		case <-time.After(leaveTimeout):
		}
	}
	if u.Identity.IsDuress {
		wipeAndReset(a, st)
		return nil
	}
	closeSession(st)
	if err := u.DeleteOwnSlot(st.KsPath); err != nil {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
	}
	if status.Last {
		wipeConfigDir(st.KsPath)
		showAfterSession(st, func() fyne.CanvasObject { return freshInstallScreen(a, st) })
		return nil
	}
	showAfterSession(st, func() fyne.CanvasObject { return BuildUnlock(a, st) })
	return nil
}
