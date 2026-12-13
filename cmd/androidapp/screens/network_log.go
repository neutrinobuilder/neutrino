package screens

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// BuildNetworkLog shows the raw log of the Tor/I2P process (the equivalent
// of the "Network" tab, torTab, of the desktop TUI, named after the network
// actually started), preceded by the Tor/H.S. status bar, as "Tor: ● out
// ● in H.S.: ●" on desktop.
func BuildNetworkLog(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_network"))

	// Real icons (theme.MediaRecordIcon recolored), not emoji in a Label: a
	// colored emoji depends on the system font, which may draw it as a gray
	// placeholder.
	outIcon := widget.NewIcon(theme.NewErrorThemedResource(theme.MediaRecordIcon()))
	inIcon := widget.NewIcon(theme.NewErrorThemedResource(theme.MediaRecordIcon()))
	hsIcon := widget.NewIcon(theme.NewErrorThemedResource(theme.MediaRecordIcon()))
	hsLabel := widget.NewLabel("H.S.:")
	setDot := func(ic *widget.Icon, up bool) {
		if up {
			ic.SetResource(theme.NewSuccessThemedResource(theme.MediaRecordIcon()))
		} else {
			ic.SetResource(theme.NewErrorThemedResource(theme.MediaRecordIcon()))
		}
	}
	refreshStatus := func() {
		// st.TorOut(), not Transport.HasCircuits() read on the spot: that is an
		// instant snapshot of the control port, prone to intermittent false reds,
		// while TorOut() is kept up in the background with retries by
		// security.RunTorHealthLoop (see the comment on State.torOut).
		setDot(outIcon, st.TorOut())
		setDot(inIcon, st.TorIn())
		// H.S. (hidden service) hidden until we have an address, as the
		// "if m.myAddr != \"\"" check on desktop: a red dot before the address
		// exists would look like a failure while the boot simply has not got there
		// yet. From then on st.HSUp(), the network node's view of the
		// publication (Transport.HSHealthy), as m.hsUp on desktop; the
		// desktop's transient gray "◌ …" lasts only a few moments and is not
		// replicated.
		if st.MyAddr == "" {
			hsIcon.Hide()
			hsLabel.Hide()
		} else {
			hsIcon.Show()
			hsLabel.Show()
			setDot(hsIcon, st.HSUp())
		}
	}
	refreshStatus()
	st.SetOnTorIn(func() { fyne.Do(refreshStatus) })
	// The ticker that checks out/H.S. periodically lives once for the whole
	// session (netboot.Start), not once per visit: here we only register
	// WHICH refreshStatus (so which statusBar, the one on screen now) gets the
	// next round, replacing the previous visit's.
	st.SetOnNetworkTick(func() { fyne.Do(refreshStatus) })
	// st.NetworkName ("Tor"/"I2P"), so a user on I2P does not see "Tor:".
	networkNameLabel := widget.NewLabel(st.NetworkName + ":")
	// Short fixed labels without wrapping: inside an HBox a wrapping
	// label gets no width of its own and is cut to a few letters.
	// The address (.onion/.b32.i2p) is one token without spaces:
	// TextWrapBreak breaks it at character level, WrapWord could not.
	addrLabel := widget.NewLabel(fmt.Sprintf(i18n.T("android.current_address"), st.MyAddr))
	addrLabel.Wrapping = fyne.TextWrapBreak
	// "Probe contacts now" forces a probe cycle at once instead of waiting
	// for the background timer, as /cnt-active (security.ByHand).
	probeBtn := widget.NewButton(wb(st.Win, i18n.T("android.probe_now")), func() {
		security.ByHand(st.Ctx, st)
	})
	// "Disconnect", as /net-disconnect: rooms closed, Tor/I2P stopped.
	disconnectBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_disconnect")), func() {
		disconnect(a, st)
	})
	// "Restart Tor", as /net-tor-restart: Tor only, I2P has no restart.
	buttons := []fyne.CanvasObject{hug(probeBtn)}
	if st.NetKind() != transport.KindI2P {
		restartBtn := widget.NewButton(wb(st.Win, i18n.T("android.tor_restart")), nil)
		restartBtn.OnTapped = func() {
			restartBtn.Disable()
			go func() {
				_ = security.RestartNetwork(st.Ctx, st)
				fyne.Do(restartBtn.Enable)
			}()
		}
		buttons = append(buttons, hug(restartBtn))
	}
	buttons = append(buttons, hug(disconnectBtn))
	statusBar := container.NewVBox(append(append([]fyne.CanvasObject{
		container.NewHBox(
			networkNameLabel, outIcon, widget.NewLabel("out"),
			inIcon, widget.NewLabel("in"),
			hsLabel, hsIcon,
		),
		addrLabel,
	}, buttons...), widget.NewSeparator())...)
	// Immediate attempt when the page opens, for quicker feedback (SelfProbe
	// has its own retries). Not the only one: security.RunTorHealthLoop
	// (netboot.Start) keeps retrying every torHealthInterval even with the page
	// closed, until TorIn() is true.
	if !st.TorIn() {
		go security.SelfProbe(st.Ctx, st)
	}

	// widget.Label, not Entry: an Entry is an INPUT field (cursor, border,
	// editable look), wrong for a read-only log. The "Copy" button (whole
	// text) covers copying.
	text := widget.NewLabel("")
	text.Wrapping = fyne.TextWrapWord
	scroll := container.NewVScroll(text)

	// Lines are added at the bottom: on opening (and at each new line) the
	// view must show the newest, not the oldest at the top, hence an explicit
	// ScrollToBottom (a VScroll otherwise always starts at offset 0).
	//
	// NetworkRefreshStarting FIRST: it clears the coalescing flag in
	// appstate.State (see networkRefreshPending/AppendNetworkLog). This
	// function already runs on the UI thread (scheduled with fyne.Do by
	// SetOnNetworkLog below), so from here on a new line may schedule another
	// refresh. The "only if this page is active NOW" guard keeps every Tor/I2P
	// log line (hundreds per second during a bootstrap) from rebuilding the
	// whole text when the page is no longer on screen (onNetwork stays
	// registered after leaving the page by design), as the desktop does
	// (tui.go: torLogMsg repaginates only if m.active == m.torTabIdx).
	refresh := func() {
		st.NetworkRefreshStarting()
		if st.ActiveTab() != "network" {
			return
		}
		text.SetText(strings.Join(st.NetworkLogLines(), "\n"))
		scroll.ScrollToBottom()
	}
	refresh()
	st.SetOnNetworkLog(func() { fyne.Do(refresh) })
	// The first ScrollToBottom above has no effect yet: scroll is not in the
	// widget tree with a real size (Container.Refresh, called by
	// Navigator.show AFTER this function returns, assigns it), and
	// Scroll.ScrollToBottom relies on Size(), still zero here
	// (internal/widget/scroller.go). Retried from a goroutine after the layout
	// has run.
	go func() {
		time.Sleep(50 * time.Millisecond)
		fyne.DoAndWait(scroll.ScrollToBottom)
	}()

	copyBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy_error")), func() {
		fyne.CurrentApp().Clipboard().SetContent(text.Text)
	})

	// Page "⋮" menu on the left, as on every page.
	menuRow := hug(generalPageMenuButton(st))
	top := container.NewVBox(menuRow, statusBar)
	return container.NewBorder(top, hug(copyBtn), nil, nil, scroll)
}
