package screens

import (
	"context"
	"errors"
	"image"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/qroptical"
)

// LeaveCodeWhere is where the app shows the leave code again: the list
// of the devices page.
func LeaveCodeWhere() string {
	return `"` + i18n.T("android.devices_page_title") + ` → ` + i18n.T("android.known_devices_button") + `"`
}

// NetAddDeviceName is the entry of a device into this device's network as
// the app names it in the guides.
func NetAddDeviceName() string { return `"` + i18n.T("android.net_add_device_button") + `"` }

// startNetShowCard shows this device's network card on a page of its own
// and opens it to one device not in its network until the page is left
// or a challenge's lifetime runs out (the touch equivalent of
// /net-show-card). A device with siblings is first asked to leave its
// network.
func startNetShowCard(a fyne.App, st *appstate.State) {
	if refuseOffline(st) {
		return
	}
	title := i18n.T("android.net_show_card_button")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_indoor_sync_unavailable"))
		return
	}
	card, err := st.Device.NetworkCard()
	if errors.Is(err, keystore.ErrNetEntrySiblings) {
		showConfirm(title, i18n.T("devices.net_card_leave_first"), func(ok bool) {
			if ok {
				askLeave(st, title, func() { startNetShowCard(a, st) })
			}
		}, st.Win)
		return
	}
	if err != nil {
		ShowCopyableError(err, st)
		return
	}
	uri := devicenet.NetworkCardURI(card)
	label := card.Entry.Label
	if label == "" {
		label = st.KS.DeviceLabel
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(keymodel.ChallengeLifetime)*time.Second)
	codes := newIndoorCodePrompts(st)
	shown := true
	var once sync.Once
	var closeEntry func()
	// end closes the card once, on the UI goroutine; leave also pops its
	// page when still shown.
	end := func(leave bool) {
		once.Do(func() {
			cancel()
			if closeEntry != nil {
				closeEntry()
			}
			codes.close()
			if leave && shown {
				shown = false
				st.Nav.Pop()
			}
		})
	}
	closeEntry = st.Device.OpenEntry(codes.prompts(), func(l string, err error) {
		fyne.Do(func() {
			end(true)
			line, failed := devicenet.NetEntryOutcomeLine(l, err, true, ConfirmName())
			if failed {
				st.AppendConsoleError(line)
			} else {
				st.AppendConsoleEvent(line)
			}
			showInfo(title, line, st.Win)
		})
	})
	go func() {
		<-ctx.Done()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fyne.Do(func() {
				end(true)
				st.AppendConsoleEvent(i18n.T("devices.net_card_closed"))
			})
		}
	}()
	st.Nav.Push(func() fyne.CanvasObject {
		back := widget.NewButton("<", func() {
			shown = false
			end(false)
			st.AppendConsoleEvent(i18n.T("devices.net_card_closed"))
			st.Nav.Pop()
		})
		info := widget.NewLabel(i18n.T("devices.net_card_info", label, NetAddDeviceName()))
		info.Wrapping = fyne.TextWrapWord
		status := widget.NewLabel(i18n.T("android.qr_send_preparing"))
		status.Wrapping = fyne.TextWrapWord
		qrImg := canvas.NewImageFromImage(image.NewGray(image.Rect(0, 0, 1, 1)))
		qrImg.FillMode = canvas.ImageFillContain
		qrImg.SetMinSize(fyne.NewSize(qrOpticalImageSize, qrOpticalImageSize))
		go runQRSendAnimationRaw(ctx, []byte(uri), qrImg, status, qrSendOptsFrom(st.Config))
		copyBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_card_copy")), func() {
			a.Clipboard().SetContent(uri)
			st.AppendConsoleEvent(i18n.T("tui.info_copy_uri_done"))
		})
		saveBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_card_save")), func() {
			saveToFile(st, "network-card-"+keystore.SanitizeBackupName(label)+".txt", []byte(uri+"\n"))
		})
		return container.NewVScroll(container.NewVBox(
			container.NewHBox(hug(back)),
			info, status, qrImg, hug(copyBtn), hug(saveBtn),
		))
	})
}

// startNetAddDevice reads a network card, pasted or scanned, asks this
// device's network password and admits the card's device into this
// device's network, showing and asking the two codes (the touch
// equivalent of /net-add-device).
func startNetAddDevice(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
	title := i18n.T("android.net_add_device_button")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_indoor_sync_unavailable"))
		return
	}
	paste := widget.NewMultiLineEntry()
	paste.SetPlaceHolder(i18n.T("android.net_card_paste"))
	paste.Wrapping = fyne.TextWrapBreak
	var d dialog.Dialog
	scan := widget.NewButton(wb(st.Win, i18n.T("android.net_card_scan")), func() {
		d.Hide()
		startQRReceiveRaw(st.Config.QRScanTimeoutDuration(), func(recv *qroptical.Receiver, scanErr error) {
			if scanErr != nil || !recv.Done() {
				if scanErr == nil {
					scanErr = errors.New(i18n.T("keystore.err_net_card_invalid"))
				}
				ShowCopyableError(scanErr, st)
				return
			}
			addDeviceFromText(st, title, string(recv.Bytes()))
		})
	})
	d = dialog.NewCustomConfirm(title, i18n.T("android.ok"), i18n.T("android.cancel"), container.NewVBox(paste, hug(scan)), func(ok bool) {
		if ok {
			addDeviceFromText(st, title, paste.Text)
		}
	}, st.Win)
	d.Show()
}

// addDeviceFromText parses text as a network card and runs the entry of
// its device after the network password.
func addDeviceFromText(st *appstate.State, title, text string) {
	card, err := devicenet.ParseNetworkCardURI(strings.TrimSpace(text))
	if err != nil {
		ShowCopyableError(err, st)
		return
	}
	askNetPassword(st, title, func(password string) error {
		fyne.Do(func() { st.AppendConsoleEvent(i18n.T("devices.net_add_device_started")) })
		codes := newIndoorCodePrompts(st)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(keymodel.ChallengeLifetime)*time.Second+2*time.Minute)
		label, err := st.Device.AddDevice(ctx, card, password, codes.prompts())
		cancel()
		codes.close()
		if errors.Is(err, keystore.ErrNetPassword) {
			return err
		}
		fyne.Do(func() {
			line, failed := devicenet.NetEntryOutcomeLine(label, err, false, ConfirmName())
			if failed {
				st.AppendConsoleError(line)
			} else {
				st.AppendConsoleEvent(line)
			}
			showInfo(title, line, st.Win)
		})
		return nil
	})
}

// startNetLeave asks to confirm the exit of this device from its
// network, then the device network password, and takes the device out
// (the touch equivalent of /net-leave).
func startNetLeave(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
	title := i18n.T("android.net_leave_button")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_indoor_sync_unavailable"))
		return
	}
	if d, ok := st.Session.Devices(); !ok || len(d.Siblings) == 0 {
		showInfo(title, i18n.T("keystore.err_net_leave_alone"), st.Win)
		return
	}
	showConfirm(title, i18n.T("tui.net_leave_confirm"), func(ok bool) {
		if ok {
			askLeave(st, title, func() {
				text := i18n.T("devices.net_left")
				if d, ok := st.Session.Devices(); ok && d.LeaveCode != "" {
					text += "\n\n" + devicenet.LeaveCodeLine(d.LeaveCode, LeaveCodeWhere())
				}
				showInfo(title, text, st.Win)
			})
		}
	}, st.Win)
}

// askLeave asks the device network password and takes this device out of
// its network; then runs on the UI goroutine once out.
func askLeave(st *appstate.State, title string, then func()) {
	askNetPassword(st, title, func(password string) error {
		err := st.Device.Leave(password, func(acked, total int) {
			st.AppendConsoleEvent(devicenet.NetLeaveOutcomeLine(acked, total))
		})
		if err != nil {
			return err
		}
		fyne.Do(func() {
			st.AppendConsoleEvent(i18n.T("devices.net_left"))
			if d, ok := st.Session.Devices(); ok && d.LeaveCode != "" {
				st.AppendConsoleEvent(devicenet.LeaveCodeLine(d.LeaveCode, LeaveCodeWhere()))
			}
			then()
		})
		return nil
	})
}
