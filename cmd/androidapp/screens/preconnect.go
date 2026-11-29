package screens

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/androidfs"
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/internal/config"
	"neutrino/internal/dohresolver"
	"neutrino/internal/i18n"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
	"neutrino/internal/version"
)

// bridgesDownloadTimeout bounds one bridge type's download.
const bridgesDownloadTimeout = 30 * time.Second

// BuildPreConnect runs between unlock and the start of Tor/I2P: it shows
// the network and the bridge state and lets the user change them,
// download or add bridges, or remove the saved ones, before connecting.
// Every choice is saved into the encrypted settings section and applies
// to the connection about to start. The "⋮" application menu is the same
// as after connecting.
func BuildPreConnect(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_preconnect"))
	title := widget.NewLabel(i18n.T("android.preconnect_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	body := wrappedLabel(i18n.T("android.preconnect_body"))
	// Version and embedded components, first thing after the unlock as on
	// the desktop terminal; the Console repeats them as its first lines.
	versionInfo := wrappedLabel(strings.TrimRight(i18n.T("cli.version", version.Full())+version.ComponentBlock(), "\n"))

	bPath, pathErr := androidfs.BridgesPath(a)
	choices := container.NewVBox()
	var refresh func()

	save := func(change func(*config.Config)) {
		next := st.Config
		change(&next)
		if err := netboot.SaveSettings(st, next); err != nil {
			ShowCopyableError(err, st)
		}
		refresh()
	}

	refresh = func() {
		cfg := st.Config
		isTor := netboot.NetKind(cfg) == transport.KindTor
		saved := 0
		if pathErr == nil {
			saved = tornode.CountBridgeLines(bPath)
		}

		var status string
		if isTor {
			state := i18n.T("cli.preconnect_bridges_off")
			switch {
			case saved == 0:
				state = i18n.T("cli.preconnect_bridges_none")
			case cfg.BridgesEnabled:
				state = i18n.T("cli.preconnect_bridges_on", cfg.BridgeDefault, cfg.BridgeFallback)
			}
			status = i18n.T("cli.preconnect_status", i18n.T("android.net_tor"), state)
		} else {
			status = i18n.T("cli.preconnect_status_i2p", i18n.T("android.net_i2p"))
		}

		objs := []fyne.CanvasObject{
			wrappedLabel(strings.TrimSpace(status)),
			hug(widget.NewButton(wb(st.Win, i18n.T("android.net_tor")), func() {
				save(func(c *config.Config) { c.Net = string(transport.KindTor) })
			})),
			hug(widget.NewButton(wb(st.Win, i18n.T("android.net_i2p")), func() {
				save(func(c *config.Config) { c.Net = string(transport.KindI2P) })
			})),
		}
		if isTor && pathErr == nil {
			objs = append(objs, widget.NewSeparator())
			if saved > 0 {
				enabled := widget.NewCheck("", func(on bool) {
					save(func(c *config.Config) { c.BridgesEnabled = on })
				})
				enabled.Checked = cfg.BridgesEnabled
				objs = append(objs, newWrappingCheck(i18n.T("android.preconnect_bridges_enabled"), enabled))
				if cfg.BridgesEnabled {
					primary := widget.NewSelect(tornode.BridgeTransports, nil)
					primary.Selected = cfg.BridgeDefault
					primary.OnChanged = func(v string) {
						save(func(c *config.Config) { c.BridgeDefault = v })
					}
					fallback := widget.NewSelect(tornode.BridgeTransports, nil)
					fallback.Selected = cfg.BridgeFallback
					fallback.OnChanged = func(v string) {
						save(func(c *config.Config) { c.BridgeFallback = v })
					}
					objs = append(objs,
						container.NewVBox(wrappedLabel(i18n.T("android.preconnect_bridge_default")), primary),
						container.NewVBox(wrappedLabel(i18n.T("android.preconnect_bridge_fallback")), fallback),
					)
				}
			} else {
				objs = append(objs, wrappedLabel(i18n.T("android.preconnect_bridges_none")))
			}
			objs = append(objs,
				hug(widget.NewButton(wb(st.Win, i18n.T("android.preconnect_bridges_get")), func() {
					downloadBridges(st, bPath, refresh)
				})),
				hug(widget.NewButton(wb(st.Win, i18n.T("android.preconnect_bridges_add")), func() {
					addBridgesFromQR(a, st, bPath, refresh)
				})),
			)
			if saved > 0 {
				objs = append(objs, hug(widget.NewButton(wb(st.Win, i18n.T("android.preconnect_bridges_remove")), func() {
					removeSavedBridges(st, bPath, save)
				})))
			}
		}
		choices.Objects = objs
		choices.Refresh()
	}
	refresh()

	connectBtn := widget.NewButton(wb(st.Win, i18n.T("android.preconnect_button")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildBootstrap(a, st) })
	})

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(BuildOverflowMenu(a, st))),
		versionInfo,
		widget.NewSeparator(),
		title, body, choices,
		widget.NewSeparator(),
		container.NewHBox(hug(generalPageMenuButton(a, st))),
		hug(connectBtn),
	))
}

// downloadBridges fetches the bridges of every supported type from
// bridges.torproject.org, resolving names via DNS-over-HTTPS, and saves
// them to path, replacing its content.
func downloadBridges(st *appstate.State, path string, done func()) {
	ctx, cancel := context.WithCancel(context.Background())
	progress := wrappedLabel("")
	var d dialog.Dialog
	cancelBtn := widget.NewButton(wb(st.Win, i18n.T("android.cancel")), func() {
		cancel()
		d.Hide()
	})
	d = dialog.NewCustomWithoutButtons(i18n.T("android.preconnect_bridges_get"),
		container.NewVBox(progress, widget.NewProgressBarInfinite(), hug(cancelBtn)), st.Win)
	d.Show()
	go func() {
		defer cancel()
		cli := dohresolver.HTTPClient(bridgesDownloadTimeout)
		var all, warnings []string
		for _, tr := range tornode.BridgeTransports {
			fyne.Do(func() { progress.SetText(strings.TrimSpace(i18n.T("bridges.downloading", tr))) })
			bridges, err := tornode.FetchBridges(ctx, cli, tr)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				warnings = append(warnings, strings.TrimSpace(i18n.T("bridges.warn_transport", tr, err)))
				continue
			}
			all = append(all, bridges...)
		}
		var result error
		if len(all) == 0 {
			result = errors.New(strings.Join(append(warnings, i18n.T("bridges.err_none_found")), "\n"))
		} else if err := tornode.SaveBridgeLines(path, all); err != nil {
			result = errors.New(i18n.T("bridges.err_save", err))
		}
		if ctx.Err() != nil {
			return
		}
		fyne.Do(func() {
			d.Hide()
			if result != nil {
				ShowCopyableError(result, st)
			} else {
				msg := strings.TrimSpace(i18n.T("bridges.saved_count", len(all), path))
				if len(warnings) > 0 {
					msg += "\n" + strings.Join(warnings, "\n")
				}
				showInfo(i18n.T("android.preconnect_bridges_get"), msg, st.Win)
			}
			done()
		})
	}()
}

// addBridgesFromQR reads bridge lines from a QR (file or camera) and adds
// them to path, dropping exact duplicates.
func addBridgesFromQR(a fyne.App, st *appstate.State, path string, done func()) {
	showQrSourceDialog(a, st, func(text string) {
		added, total, err := tornode.MergeBridgeLines(path, text)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		showInfo(i18n.T("android.preconnect_bridges_add"), strings.TrimSpace(i18n.T("bridges.added_from_qr", added, total, path)), st.Win)
		done()
	})
}

// removeSavedBridges deletes the saved bridges after confirmation and
// turns their use off.
func removeSavedBridges(st *appstate.State, path string, save func(func(*config.Config))) {
	showConfirm(i18n.T("android.preconnect_bridges_remove"), i18n.T("android.preconnect_bridges_remove_confirm"), func(ok bool) {
		if !ok {
			return
		}
		if err := os.Remove(path); err != nil {
			ShowCopyableError(fmt.Errorf("%s", i18n.T("bridges.err_remove", err)), st)
			return
		}
		save(func(c *config.Config) { c.BridgesEnabled = false })
		showInfo(i18n.T("android.preconnect_bridges_remove"), i18n.T("bridges.removed"), st.Win)
	}, st.Win)
}
