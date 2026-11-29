package screens

import (
	"context"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/keepalive"
	"neutrino/androidapp/netboot"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// BuildBootstrap starts the transport network and the local server in the
// background (netboot.Start) and shows the progress, the same sequence as
// cmd/main.go:runMain behind a screen instead of a terminal. On success it
// moves to the main shell.
//
// The "Cancel" button is the way out of a slow bootstrap: the sequence
// unlock, BuildPreConnect, BuildBootstrap always uses Replace, so the stack
// stays at depth 1 and the Back key (Navigator.Pop, a no-op at depth 1)
// offers no exit.
//
// bootCtx is a context.WithCancel DERIVED from st.Ctx (never st.Ctx itself,
// which must live for the whole process, see netboot.Start): cancelling it
// on "Cancel" ends ONLY this start attempt. It is safe mid-start:
// internal/i2pnode.StartI2p runs i2pd with exec.CommandContext(ctx, ...),
// so cancelling bootCtx ends it at once, closing the SAM connection and
// releasing any blocking read in internal/transport/sam.go
// (samSessionCreate); a second attempt after "Cancel" does not leave an
// orphan i2pd running.
func BuildBootstrap(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_bootstrap"))
	status := widget.NewLabel(i18n.T("android.bootstrap_starting"))
	status.Wrapping = fyne.TextWrapWord
	bar := widget.NewProgressBar()
	// Below the bar, while the percentage is still: how long, and when
	// the automatic restart comes (transport.StallWatch), as on desktop.
	stallLabel := widget.NewLabel("")
	stallLabel.Wrapping = fyne.TextWrapWord
	stallLabel.Hide()

	bootCtx, bootCancel := context.WithCancel(st.Ctx)
	cancelBtn := widget.NewButton(wb(st.Win, i18n.T("android.bootstrap_cancel_button")), func() {
		bootCancel()
		st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(a, st) })
	})

	netKind := netboot.NetKind(st.Config)
	netName := i18n.T("android.net_tor")
	if netKind == transport.KindI2P {
		netName = i18n.T("android.net_i2p")
	}

	go func() {
		// bootCtx, not st.Ctx directly (and never a local context.WithTimeout with
		// defer cancel here): netboot.Start needs it for the life of the process
		// (Tor, local WS server, periodic probe), not only for the bootstrap; see
		// bootCtx above for how "Cancel" still works.
		err := netboot.Start(bootCtx, a, st, func(pct int) {
			text := i18n.T("android.bootstrap_progress", netName, pct)
			// On desktop this percentage is a transient fmt.Print before the TUI
			// starts and never reaches a persistent tab. Here likewise: only the
			// status and bar of this loading screen (replaced by the shell once the
			// bootstrap completes), never written to a log.
			fyne.Do(func() {
				bar.SetValue(float64(pct) / 100)
				status.SetText(text)
			})
		}, func(stalled, left time.Duration) {
			fyne.Do(func() {
				if stalled == 0 {
					stallLabel.Hide()
					return
				}
				stallLabel.SetText(i18n.T("cli.net_bootstrap_stall", int(stalled/time.Second), int(left/time.Second)))
				stallLabel.Show()
			})
		})
		if err != nil {
			// "Cancel" ended this attempt on purpose: not an error.
			if bootCtx.Err() != nil {
				return
			}
			fyne.Do(func() {
				status.SetText(i18n.T("android.bootstrap_failed", err))
				ShowCopyableError(err, st)
			})
			return
		}
		// The "[1/3]/[2/3]/[3/3]" lines (as on desktop, same "cli.*" i18n keys)
		// were already written to the Console by netboot.Start through
		// st.AppendConsole. The keepalive is best-effort: a failure (permission
		// denied by the device, a development APK built without inject_jnilibs.sh)
		// must never block entering the shell; it only loses the protection from
		// background suspension.
		_ = keepalive.Start(i18n.T("android.keepalive_notification"))
		fyne.Do(func() {
			// The shell (header and two rows of buttons) is the window's fixed chrome,
			// not a page on st.Nav's stack: installed here once through SetRootContent
			// (not st.Win.SetContent, which would bypass the interface lock overlay,
			// see appstate.Navigator.root). From here on st.Nav.Push/Replace/Pop write
			// into the outlet (appstate.Navigator.SetOutlet), keeping header and
			// buttons always visible.
			root, outlet := BuildShell(a, st)
			st.Nav.SetRootContent(root)
			st.Nav.SetOutlet(outlet)
			// The page active right after the boot is the Console: always present,
			// unlike "Network", which is optional on desktop, and where both the event
			// log and the errors go.
			st.Nav.Replace(func() fyne.CanvasObject { return BuildConsole(a, st) })
			st.SetOnRestoreAsk(func() { fyne.Do(func() { startRestoreAsk(st) }) })
			st.SetOnProbeAsk(func() { fyne.Do(func() { askAfterProbe(st) }) })
		})
	}()

	return container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st))),
		status, bar, stallLabel, hug(cancelBtn),
	)
}
