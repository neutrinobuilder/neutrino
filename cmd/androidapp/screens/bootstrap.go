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
	"neutrino/internal/version"
)

// enterShell installs the main shell right after the unlock (or a swap
// of identity), connected or not: everything that needs no network works
// before the connection. Not connected, the page shown is the connection
// page (BuildPreConnect).
func enterShell(a fyne.App, st *appstate.State) {
	// First lines of the Console, once per session: the running version
	// is the first thing visible in any log provided for diagnosis.
	if st.TakeBootHeader() {
		st.AppendConsoleNeutral(i18n.T("cli.version", version.Full()))
		for _, l := range version.ComponentLines() {
			st.AppendConsoleNeutral(l)
		}
	}
	st.ConnectingPage = nil
	// The shell (header and rows of buttons) is the window's fixed chrome,
	// installed through SetRootContent (not st.Win.SetContent, which would
	// bypass the interface lock overlay, see appstate.Navigator.root).
	// From here on st.Nav.Push/Replace/Pop write into the outlet.
	root, outlet := BuildShell(a, st)
	st.Nav.SetRootContent(root)
	st.Nav.SetOutlet(outlet)
	st.SetOnRestoreAsk(func() { fyne.Do(func() { startRestoreAsk(st) }) })
	st.SetOnProbeAsk(func() { fyne.Do(func() { askAfterProbe(st) }) })
	if st.Connected() {
		st.NavigateTab("console")
		st.Nav.Replace(func() fyne.CanvasObject { return BuildConsole(a, st) })
		return
	}
	st.NavigateTab("network")
	st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(a, st) })
}

// networkPage is the page of the network button: the connection page
// while not connected, the progress while connecting, the network log
// once connected.
func networkPage(a fyne.App, st *appstate.State) fyne.CanvasObject {
	switch {
	case st.ConnectingPage != nil:
		return st.ConnectingPage
	case st.Connected():
		return BuildNetworkLog(a, st)
	}
	return BuildPreConnect(a, st)
}

// disconnect is /net-disconnect and the "Disconnect" button: the rooms
// close, Tor/I2P stop, and the interface goes on without network.
func disconnect(a fyne.App, st *appstate.State) {
	if !st.Connected() {
		st.AppendConsoleError(i18n.T("tui.err_not_connected_plain"))
		return
	}
	go func() {
		closed := netboot.Stop(st)
		_ = keepalive.Stop()
		fyne.Do(func() {
			if st.RemoveRoomTab != nil {
				for _, id := range closed {
					st.RemoveRoomTab(id)
				}
			}
			st.AppendConsoleEventNeutral(i18n.T("tui.net_disconnected"))
			if st.ActiveTab() == "network" {
				st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(a, st) })
			}
		})
	}()
}

// BuildBootstrap starts the transport network and the local server in the
// background (netboot.Start) and shows the progress, inside the shell.
// On success the Console is shown, if this page is still on screen.
//
// The network runs in a context.WithCancel DERIVED from st.Ctx, kept as
// st.NetCancel: "Cancel" ends this attempt, /net-disconnect the network
// once connected (netboot.Stop). Cancelling it mid-start is safe:
// internal/i2pnode.StartI2p runs i2pd with exec.CommandContext(ctx, ...),
// so a second attempt after "Cancel" does not leave an orphan i2pd
// running.
func BuildBootstrap(a fyne.App, st *appstate.State) fyne.CanvasObject {
	if st.ConnectingPage != nil {
		return st.ConnectingPage
	}
	st.SetPageHelp(i18n.T("android.help_bootstrap"))
	status := widget.NewLabel(i18n.T("android.bootstrap_starting"))
	status.Wrapping = fyne.TextWrapWord
	bar := widget.NewProgressBar()
	// Below the bar, while the percentage is still: how long, and when
	// the automatic restart comes (transport.StallWatch), as on desktop.
	stallLabel := widget.NewLabel("")
	stallLabel.Wrapping = fyne.TextWrapWord
	stallLabel.Hide()

	netCtx, netCancel := context.WithCancel(st.Ctx)
	st.NetCancel = netCancel
	var page fyne.CanvasObject
	cancelBtn := widget.NewButton(wb(st.Win, i18n.T("android.bootstrap_cancel_button")), func() {
		netCancel()
		if st.ConnectingPage == page {
			st.ConnectingPage = nil
			st.NetCancel = nil
		}
		st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(a, st) })
	})

	netKind := netboot.NetKind(st.Config)
	netName := i18n.T("android.net_tor")
	if netKind == transport.KindI2P {
		netName = i18n.T("android.net_i2p")
	}

	go func() {
		err := netboot.Start(netCtx, a, st, func(pct int) {
			text := i18n.T("android.bootstrap_progress", netName, pct)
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
			netCancel()
			fyne.Do(func() {
				// "Cancel" ended this attempt on purpose: not an error.
				if st.ConnectingPage != page {
					return
				}
				st.ConnectingPage = nil
				st.NetCancel = nil
				status.SetText(i18n.T("android.bootstrap_failed", err))
				st.AppendConsoleError(i18n.T("android.bootstrap_failed", err))
				ShowCopyableError(err, st)
			})
			return
		}
		// The keepalive is best-effort: a failure (permission denied by the
		// device, a development APK built without inject_jnilibs.sh) never
		// blocks the connection; it only loses the protection from
		// background suspension.
		_ = keepalive.Start(i18n.T("android.keepalive_notification"))
		fyne.Do(func() {
			if st.ConnectingPage == page {
				st.ConnectingPage = nil
			}
			if st.ActiveTab() == "network" {
				st.NavigateTab("console")
				st.Nav.Replace(func() fyne.CanvasObject { return BuildConsole(a, st) })
			}
		})
	}()

	page = container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st))),
		status, bar, stallLabel, hug(cancelBtn),
	)
	st.ConnectingPage = page
	return page
}

// refuseOffline answers "not connected" in the Console for an action that
// reaches other devices at once, while not connected.
func refuseOffline(st *appstate.State) bool {
	if st.Connected() {
		return false
	}
	st.AppendConsoleError(i18n.T("tui.err_not_connected"))
	return true
}
