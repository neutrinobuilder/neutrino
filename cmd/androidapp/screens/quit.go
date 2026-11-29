package screens

import (
	"context"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/keepalive"
	"neutrino/androidapp/securewindow"
	"neutrino/internal/i18n"
)

// confirmQuit asks for confirmation before running /quit. See doQuit for
// what "quitting" means on an OS that does not let apps end their own
// Activity from code (driver.Quit() is a no-op on Android/iOS, see main.go).
func confirmQuit(a fyne.App, st *appstate.State) {
	showConfirm(i18n.T("android.quit_title"), i18n.T("android.quit_confirm"), func(ok bool) {
		if !ok {
			return
		}
		doQuit(a, st)
	}, st.Win)
}

// doQuit is the Android equivalent of /quit (tui.go: cmdExit) within the
// platform limit above: it cannot end the process cleanly, so it closes
// everything /quit would close on desktop (every network connection, the
// local WS server, Tor, the probe cycle) and takes the user back to the
// unlock screen, as after a restart. The Go process may stay alive in the
// background (no network open, no notification left after
// keepalive.Stop) and the OS may end it at any moment without losing
// state (the keystore is already on disk).
//
// It runs in a goroutine separate from the button tap: GracefulClose does
// network I/O (a close frame per room), and blocking the Fyne goroutine
// would freeze the UI until it returns.
func doQuit(a fyne.App, st *appstate.State) {
	go func() {
		for _, room := range st.OpenRooms() {
			if room.Cli != nil {
				room.Cli.GracefulClose()
			}
			if room.Cancel != nil {
				room.Cancel()
			}
		}
		st.ClearOpenRooms()

		// Cancel Tor, WS server, knock forwarder and probe loop (netboot.Start:
		// all of them stop on ctx.Done()), then replace Ctx/Cancel at once with a
		// fresh pair (see the field comment in appstate.State): a new
		// BuildBootstrap after a new unlock must not start from a cancelled
		// context.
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

		// The next unlock may open another identity of the file (or the
		// decoy): nothing held in memory for this one (Console, invites,
		// knocks, contact reachability, alerts) carries over.
		st.ResetIdentityState()
		resetDevicePrompts()
		// Back to the unlock screen: the window is secure again until the
		// next identity's settings say otherwise.
		_ = securewindow.Set(true)

		// Drops the unlocked slot: /quit returns to the unlock screen, the
		// only way to open another identity of the file (its own password
		// selects it, screens/unlock.go). On the UI goroutine, the same one
		// that runs the rooms' late events: each of them sees either the
		// full session or KS == nil.
		fyne.Do(func() {
			st.ClearSession()
			st.Nav.Reset(func() fyne.CanvasObject { return BuildUnlock(a, st) })
		})
	}()
}
