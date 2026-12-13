package screens

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/androidfs"
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/keepalive"
	"neutrino/androidapp/netboot"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// wipeConfigDir overwrites and deletes EVERY file in the app's private
// directory (keystore.bin, config.json, tor_bridges, and any other file),
// as wipeConfigDir in cmd/main.go. If listing the directory fails, it
// falls back to the keystore alone instead of deleting nothing.
func wipeConfigDir(ksPath string) {
	dir := filepath.Dir(ksPath)
	paths, err := androidfs.WipeDirFiles(dir)
	if err != nil {
		paths = []string{ksPath}
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			_ = secureDelete(path, 10)
		}
	}
}

// freshInstallScreen returns the screen main.go would show on a real first
// start (no keystore on disk), with the same logic (language already in
// Preferences: BuildWizardChoice, otherwise BuildWizardLang). Used by every
// kind of nuke that must end in a "just installed" state without any
// explicit notice: secure and express nuke (below), duress (unlock.go).
func freshInstallScreen(a fyne.App, st *appstate.State) fyne.CanvasObject {
	if a.Preferences().String("lang") == "" {
		return BuildWizardLang(a, st)
	}
	return BuildWizardChoice(a, st)
}

// BuildNuke is the secure erasure, as /sec-clear-all on desktop: once
// "NUKE" is typed, wipeAndReset closes the session, overwrites every slot
// of the file and overwrites and deletes every file of the private
// directory; the app is an installed package, so the only visible result
// is a silent reset to "just installed" (freshInstallScreen above), with
// no notice and no manual action needed.
func BuildNuke(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_nuke"))
	title := widget.NewLabel(i18n.T("android.nuke_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	warning := widget.NewLabel(i18n.T("android.nuke_warning"))
	warning.Wrapping = fyne.TextWrapWord

	confirm := widget.NewEntry()
	confirm.SetPlaceHolder("NUKE")

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	goBtn := widget.NewButton(wb(st.Win, i18n.T("android.nuke_confirm_button")), func() {
		if confirm.Text != "NUKE" {
			errLabel.SetText(i18n.T("android.nuke_wrong_confirmation"))
			return
		}
		go wipeAndReset(a, st)
	})

	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(st)), hug(back))
	content := container.NewVBox(backRow, title, warning, confirm, errLabel, hug(goBtn))
	return container.NewVScroll(content)
}

// wipeAndReset closes the session (closeSession), overwrites every slot
// of the file, then overwrites and deletes every file of the app's
// private directory, and shows the first-run screen.
func wipeAndReset(a fyne.App, st *appstate.State) {
	u := st.Session
	closeSession(st)
	if u != nil {
		if err := u.ObliterateAllAndWrite(st.KsPath); err != nil {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
		}
	}
	wipeConfigDir(st.KsPath)
	showAfterSession(st, func() fyne.CanvasObject { return freshInstallScreen(a, st) })
}

// closeSession closes the open rooms, stops the device channel, the
// network and the keep-alive; the session itself stays until
// showAfterSession.
func closeSession(st *appstate.State) {
	for _, room := range st.OpenRooms() {
		if room.Cli != nil {
			room.Cli.GracefulClose()
		}
		if room.Cancel != nil {
			room.Cancel()
		}
	}
	st.ClearOpenRooms()
	if st.Device != nil {
		st.Device.Stop()
		st.Device = nil
	}
	if st.Cancel != nil {
		st.Cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	st.Ctx = ctx
	st.Cancel = cancel
	_ = keepalive.Stop()
	st.ResetIdentityState()
	resetDevicePrompts()
}

// showAfterSession drops the session and shows screen, on the UI
// goroutine, serialized with the rooms' late events.
func showAfterSession(st *appstate.State, screen func() fyne.CanvasObject) {
	fyne.Do(func() {
		st.ClearSession()
		st.Nav.Reset(screen)
	})
}

// LockTick is one periodic check of the interface lock: the automatic
// lock after the idle time, then the "time" nuke trigger once the
// interface stayed locked past its threshold.
func LockTick(a fyne.App, st *appstate.State) {
	st.CheckAutoLock()
	if st.ShouldTimeNuke() {
		NukeExpress(a, st, keystore.SelfReasonTime)
	}
}

// nukeRunning is set while a NukeExpress run is in progress.
var nukeRunning atomic.Bool

// NukeExpress is the Android equivalent of /sec-nukex, also run by the
// timed nuke and by a duress PIN at the interface lock screen: no
// confirmation. It overwrites every contact of the session identity and
// its decoy counterpart, overwrites every slot of the file but the
// decoy's (ObliterateAllButDuressAndWrite), then promotes the decoy
// (PromoteDuress): the app keeps running on it, on the same network, with
// a fresh shell and the Console as if the decoy had been running from
// the start (appstate.State.SwapConsole), the interface unlocked. On the decoy
// session itself it does nothing. The file is never deleted.
func NukeExpress(a fyne.App, st *appstate.State, reason string) {
	u := st.Session
	if u == nil || u.Identity.IsDuress {
		return
	}
	// One run at a time: the timed trigger keeps firing until the decoy
	// session unlocks the interface.
	if !nukeRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		// Rescue pod: the revokes toward the contacts and the
		// self-alert, signed while the devices section is still
		// readable, are assembled while the identity still holds them
		// and retried in the background on the app's network; the
		// device hidden service is withdrawn only after the decoy
		// identity is published.
		dc := st.Device
		snap := security.RescuePodSnapshot(st)
		if dc != nil {
			if sa, ok := dc.PrepareSelfAlert(reason); ok {
				snap.SelfAlert = dc.PodSelfAlert(sa)
			}
		}
		st.Device = nil
		security.StartRescuePod(st, snap)
		promoted, perr := security.NukeToDecoy(st)

		for _, room := range st.OpenRooms() {
			if room.Cli != nil {
				room.Cli.GracefulClose()
			}
			if room.Cancel != nil {
				room.Cancel()
			}
		}
		st.ClearOpenRooms()
		st.SwapIdentityState()
		resetDevicePrompts()

		if perr != nil {
			// No decoy to continue on: stop the network and return to the
			// unlock screen; the file was not touched beyond the overwrite.
			st.ResetIdentityState()
			if dc != nil {
				dc.Stop()
			}
			if st.Cancel != nil {
				st.Cancel()
			}
			ctx, cancel := context.WithCancel(context.Background())
			st.Ctx = ctx
			st.Cancel = cancel
			_ = keepalive.Stop()
			fyne.Do(func() {
				st.ClearSession()
				st.Nav.Reset(func() fyne.CanvasObject { return BuildUnlock(a, st) })
				st.Unlock()
				nukeRunning.Store(false)
			})
			return
		}

		var decoyUp chan struct{}
		if dc != nil {
			decoyUp = make(chan struct{})
			go dc.WithdrawWhenUp(decoyUp)
		}

		connected := st.Connected()
		openSession(a, st, promoted)
		if connected {
			// Republish also applies the swap to the Console
			// (appstate.State.SwapConsole).
			if err := netboot.Republish(st); err != nil {
				st.SwapConsole("")
				st.AppendConsoleError(err.Error())
			}
		} else {
			st.SwapConsole("")
		}
		// The decoy is up: the device hidden service may be withdrawn
		// once the self-alert is delivered.
		if decoyUp != nil {
			close(decoyUp)
		}
		fyne.Do(func() {
			// The decoy's shell, on the same network when connected.
			enterShell(a, st)
			// The lock overlay, if shown, hides the previous identity
			// until the decoy's shell is in place.
			st.Unlock()
			nukeRunning.Store(false)
		})
	}()
}
