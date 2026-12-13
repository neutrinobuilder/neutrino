// Neutrino Android app (Fyne).
package main

import (
	"context"
	"os"
	"time"

	"fyne.io/fyne/v2"
	fyneapp "fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/androidfs"
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/screenlock"
	"neutrino/androidapp/screens"
	"neutrino/androidapp/usbnuke"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// interfaceLockCheckInterval: the same principle as the equivalent ticker
// on the desktop TUI (tui.go: interfaceLockCheckInterval): runs for the
// whole life of the process regardless of the current threshold
// (changeable at runtime via /sec-lock-timeout or the Security page), not
// only when a threshold is already set at startup.
const interfaceLockCheckInterval = 5 * time.Second

func main() {
	keystore.SecretAccess = func(secret, op string) { client.Dbg("secret opened: %s, for %s", secret, op) }
	a := fyneapp.NewWithID("neutrino.androidapp")
	// Every dialog and pop-up goes through the gated window, so the
	// interface lock holds them back (appstate.NewGatedWindow).
	w := appstate.NewGatedWindow(a.NewWindow("Neutrino"))
	w.Resize(screens.DefaultWindowSize)

	lang := a.Preferences().String("lang")
	if lang != "" {
		i18n.SetActive(i18n.ParseLang(lang))
	}
	screens.ApplyTheme(a, a.Preferences().String("theme"))

	ctx, cancel := context.WithCancel(context.Background())
	st := &appstate.State{Win: w, Ctx: ctx, Cancel: cancel, Progress: chat.NewProgressRegistry()}
	// Every touch and every key is operator activity for the inactivity
	// lock, as every key on the desktop TUI (TouchActivity is a no-op
	// while locked).
	mobile.SetInputHook(st.TouchActivity)
	st.Nav = appstate.NewNavigator(w)
	st.Nav.SetActivityHook(st.TouchActivity)

	// Interface lock on inactivity and timed nuke: thresholds from the
	// keystore's encrypted settings, applied at unlock
	// (netboot.ApplySettings). onLockChanged always goes through
	// RunOnceStarted: the ticker below is a background goroutine that
	// must never touch the canvas directly.
	st.SetOnLockChanged(func(locked bool) {
		st.RunOnceStarted(func() {
			if locked {
				st.Nav.ShowLockOverlay(screens.BuildLockScreen(a, st))
				return
			}
			st.Nav.HideLockOverlay()
			screens.ShowPendingDevicePrompts(st)
		})
	})
	// Screen off locks the interface at once, as the OS session lock does
	// on desktop. The receiver is registered once the main loop runs.
	st.RunOnceStarted(func() {
		go func() {
			ch, err := screenlock.Watch()
			if err != nil {
				client.Dbg("screenlock: %v", err)
			}
			for range ch {
				st.SystemLock()
			}
		}()
	})
	// A new USB data connection runs the same erasure as /sec-nukex while
	// usb_nuke_enabled is on, read at that moment on the UI thread.
	st.RunOnceStarted(func() {
		go func() {
			ch, err := usbnuke.Watch()
			if err != nil {
				client.Dbg("usbnuke: %v", err)
			}
			for range ch {
				fyne.Do(func() {
					if st.Config.USBNukeEnabled {
						screens.NukeExpress(a, st, keystore.SelfReasonUSB)
					}
				})
			}
		}()
	})
	go func() {
		ticker := time.NewTicker(interfaceLockCheckInterval)
		defer ticker.Stop()
		for range ticker.C {
			screens.LockTick(a, st)
		}
	}()

	// Marks Fyne's mobile loop as truly started: the very first screen
	// (st.Nav.Push(start) below) is built BEFORE w.ShowAndRun(), a window
	// in which fyne.Do()/Canvas().Focus() don't work yet (see
	// appstate.State.RunOnceStarted). Must be the ONLY SetOnStarted
	// registration in the whole process: Fyne holds only one such
	// callback, a second SetOnStarted elsewhere would silently overwrite it.
	a.Lifecycle().SetOnStarted(st.MarkAppStarted)

	// Physical Back key/gesture on Android → the same Pop() as every
	// screen's touch "←" button: fires only when no widget has focus
	// (otherwise the key goes where it's needed, e.g. an Entry); if
	// already at the stack's root, the event isn't consumed: there's no
	// clean way to ask Fyne to actually terminate the Activity from
	// application code (driver.Quit() is deliberately a no-op on
	// Android/iOS, per platform guidelines): the user stays on the shell
	// until navigating elsewhere or using system controls. While the
	// interface is locked Back does nothing, as every key on desktop.
	w.Canvas().SetOnTypedKey(func(ev *fyne.KeyEvent) {
		if ev.Name == mobile.KeyBack && !st.InterfaceLocked() {
			st.Nav.Pop()
		}
	})

	ksPath, err := androidfs.KeystorePath(a)
	if err != nil {
		st.Nav.Push(func() fyne.CanvasObject {
			return widget.NewLabel(i18n.T("android.storage_error", err))
		})
		w.ShowAndRun()
		return
	}
	st.KsPath = ksPath

	var start func() fyne.CanvasObject
	if _, statErr := os.Stat(ksPath); os.IsNotExist(statErr) {
		if lang == "" {
			start = func() fyne.CanvasObject { return screens.BuildWizardLang(a, st) }
		} else {
			start = func() fyne.CanvasObject { return screens.BuildWizardChoice(a, st) }
		}
	} else {
		start = func() fyne.CanvasObject { return screens.BuildUnlock(a, st) }
	}
	st.Nav.Push(start)

	w.ShowAndRun()
}
