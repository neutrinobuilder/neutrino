package screens

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// devicePrompts holds the device-channel questions waiting for the
// interface: an alert popup requested while the interface was locked,
// the siblings whose detach question is waiting or was dismissed in
// this session (by hex DeviceID).
var devicePrompts struct {
	mu           sync.Mutex
	alertPending bool
	alertShowing bool
	// codes are the confirmation codes siblings asked this device for,
	// shown once the interface is unlocked.
	codes [][2]string
}

// installDeviceHooks routes the device channel's alert and stale-sibling
// events of st to the interface.
func installDeviceHooks(st *appstate.State) {
	st.ShowAlerts = func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertPending = true
		devicePrompts.mu.Unlock()
		fyne.Do(func() { ShowPendingDevicePrompts(st) })
	}
	st.OnConfirmCode = func(from, code string) {
		devicePrompts.mu.Lock()
		devicePrompts.codes = append(devicePrompts.codes, [2]string{from, code})
		devicePrompts.mu.Unlock()
		fyne.Do(func() { ShowPendingDevicePrompts(st) })
	}
}

// resetDevicePrompts forgets the questions of the identity the session
// ran with.
func resetDevicePrompts() {
	devicePrompts.mu.Lock()
	devicePrompts.alertPending = false
	devicePrompts.codes = nil
	devicePrompts.mu.Unlock()
}

// ShowPendingDevicePrompts shows, once the interface is unlocked, the
// alert popup if one was requested, then a confirmation code a sibling
// asked for. Runs on the UI thread.
func ShowPendingDevicePrompts(st *appstate.State) {
	if st.Session == nil || st.InterfaceLocked() {
		return
	}
	devicePrompts.mu.Lock()
	if devicePrompts.alertShowing {
		devicePrompts.mu.Unlock()
		return
	}
	if devicePrompts.alertPending {
		devicePrompts.alertPending = false
		alerts := devicenet.PopupAlerts(devicenet.OpenAlerts(st.Session))
		if len(alerts) > 0 {
			devicePrompts.alertShowing = true
			devicePrompts.mu.Unlock()
			showAlertPopup(st, alerts)
			return
		}
	}
	if len(devicePrompts.codes) == 0 {
		devicePrompts.mu.Unlock()
		return
	}
	c := devicePrompts.codes[0]
	devicePrompts.codes = devicePrompts.codes[1:]
	devicePrompts.alertShowing = true
	devicePrompts.mu.Unlock()
	showConfirmCode(st, c[0], c[1])
}

// showAlertPopup explains each alert: what happened, what Neutrino did,
// what the user has to do and why it is marked done.
func showAlertPopup(st *appstate.State, alerts []devicenet.AlertInfo) {
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	scroll := container.NewVScroll(leftAlignedMessage(devicenet.AlertPopupText(alerts)))
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.6))
	d = dialog.NewCustomWithoutButtons(i18n.T("tui.alert_popup_title"), container.NewBorder(hug(back), nil, nil, nil, scroll), st.Win)
	d.SetOnClosed(func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertShowing = false
		devicePrompts.mu.Unlock()
		ShowPendingDevicePrompts(st)
	})
	d.Show()
}

// showConfirmCode shows the confirmation code a sibling asked this
// device for, without naming the identity.
func showConfirmCode(st *appstate.State, from, code string) {
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	body := leftAlignedMessage(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), from, code) + "\n\n" + i18n.T("android.confirm_code_shown_hint"))
	d = dialog.NewCustomWithoutButtons(i18n.T("android.confirm_title"), container.NewBorder(hug(back), nil, nil, nil, body), st.Win)
	d.SetOnClosed(func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertShowing = false
		devicePrompts.mu.Unlock()
		ShowPendingDevicePrompts(st)
	})
	d.Show()
}

// startDeviceConfirm picks a sibling to confirm, sends it the challenge
// whose code it shows, then asks the code read on its screen and the
// device network password (the touch equivalent of /sec-device-confirm).
func startDeviceConfirm(st *appstate.State) {
	title := i18n.T("android.confirm_title")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_confirm_none"))
		return
	}
	var pending []keystore.SiblingEntry
	if d, ok := st.Session.Devices(); ok {
		states := st.Session.SiblingStates()
		for _, s := range d.Siblings {
			if states[string(s.DeviceID)] == keystore.SiblingToConfirm {
				pending = append(pending, s)
			}
		}
	}
	if len(pending) == 0 {
		showInfo(title, i18n.T("tui.err_confirm_none"), st.Win)
		return
	}
	labels := make([]string, len(pending))
	for i, s := range pending {
		labels[i] = siblingName(s)
	}
	pickerPopup(st, title, labels, func(i int) { requestConfirmFor(st, pending[i]) })
}

// requestConfirmFor sends target its confirmation challenge, then asks
// the code shown on its screen.
func requestConfirmFor(st *appstate.State, target keystore.SiblingEntry) {
	dc := st.Device
	if dc == nil {
		st.AppendConsoleError(i18n.T("tui.err_confirm_none"))
		return
	}
	name := siblingName(target)
	go func() {
		err := dc.RequestConfirmation(context.Background(), target.DeviceID)
		fyne.Do(func() {
			if err != nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_confirm_request"), name, err))
				return
			}
			askConfirmCode(st, target, name)
		})
	}()
}

// askConfirmCode asks the code shown on target's screen and the device
// network password, then confirms target; a wrong code asks again.
func askConfirmCode(st *appstate.State, target keystore.SiblingEntry, name string) {
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.confirm_code_prompt"), name))
	prompt.Wrapping = fyne.TextWrapWord
	code := widget.NewEntry()
	warning := widget.NewLabel(i18n.T("tui.confirm_code_warning"))
	warning.Wrapping = fyne.TextWrapWord
	pwd := widget.NewPasswordEntry()
	pwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))
	content := container.NewVBox(prompt, code, warning, pwd)
	dialog.NewCustomConfirm(i18n.T("android.confirm_title"), i18n.T("android.ok"), i18n.T("android.cancel"), content, func(ok bool) {
		if !ok {
			return
		}
		typed, password := strings.TrimSpace(code.Text), pwd.Text
		dc := st.Device
		go func() {
			err := dc.ConfirmSibling(target.DeviceID, password, typed)
			fyne.Do(func() {
				switch {
				case errors.Is(err, keystore.ErrConfirmCode):
					st.AppendConsoleError(i18n.T("tui.err_confirm_code_wrong"))
					askConfirmCode(st, target, name)
				case errors.Is(err, keystore.ErrNetPassword):
					st.AppendConsoleError(i18n.T("tui.err_net_password_wrong"))
				case err != nil:
					st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
				default:
					st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.sibling_confirmed"), name))
				}
			})
		}()
	}, st.Win).Show()
}

// siblingName is the name of sibling s, its DeviceID when unnamed.
func siblingName(s keystore.SiblingEntry) string {
	if s.Label != "" {
		return s.Label
	}
	return hex.EncodeToString(s.DeviceID)
}

// askNetPassword asks for this device's network password and runs then
// with it off the UI thread; an error is shown in Console, a wrong
// password with its own message.
func askNetPassword(st *appstate.State, title string, then func(password string) error) {
	entry := widget.NewPasswordEntry()
	entry.SetPlaceHolder(i18n.T("android.net_password_prompt"))
	dialog.NewCustomConfirm(title, i18n.T("android.ok"), i18n.T("android.cancel"), entry, func(ok bool) {
		if !ok {
			ShowPendingDevicePrompts(st)
			return
		}
		password := entry.Text
		go func() {
			err := then(password)
			fyne.Do(func() {
				if errors.Is(err, keystore.ErrNetPassword) {
					st.AppendConsoleError(i18n.T("tui.err_net_password_wrong"))
				} else if err != nil {
					st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
				}
				ShowPendingDevicePrompts(st)
			})
		}()
	}, st.Win).Show()
}

// showDevicesList shows what the own graph says of the identity's
// devices (the case text, each device with its state, the devices
// missing) and the sibling network of the file, each sibling with its
// short DeviceID and latest sign of life; a tap on a device asks its
// state (the touch equivalent of /sec-devices).
func showDevicesList(st *appstate.State) {
	var siblings []keystore.SiblingEntry
	if d, ok := st.Session.Devices(); ok {
		siblings = d.Siblings
	}
	_, rotationPending := st.KS.RootRotationPendingSnapshot()
	note := func(d keystore.OwnDevice) string {
		if len(d.Sibling) == 0 {
			return ""
		}
		var notes []string
		if !slices.ContainsFunc(siblings, func(s keystore.SiblingEntry) bool { return bytes.Equal(s.DeviceID, d.Sibling) }) {
			notes = append(notes, i18n.T("tui.device_outside_network"))
		}
		if slices.ContainsFunc(rotationPending, func(id []byte) bool { return bytes.Equal(id, d.Sibling) }) {
			notes = append(notes, i18n.T("tui.device_rotation_pending"))
		}
		return strings.Join(notes, "  ")
	}
	others := st.KS.OwnDevices()
	var sb strings.Builder
	sb.WriteString(strings.Join(devicenet.SummaryLines(st.KS.OwnSummaryNow(), others, note), "\n"))
	if len(siblings) > 0 {
		sb.WriteString("\n\n" + i18n.T("tui.siblings_list_title") + "\n\n")
		states := st.Session.SiblingStates()
		for _, s := range siblings {
			id := security.DeviceIDHexShort(s.DeviceID)
			label := s.Label
			if label == "" {
				label = id
			}
			fmt.Fprintf(&sb, "%s ·%s  %s", label, id, fmt.Sprintf(i18n.T("tui.sibling_last_seen"), s.LastSeen.Local().Format("2006-01-02 15:04")))
			if states[string(s.DeviceID)] == keystore.SiblingToConfirm {
				sb.WriteString("  " + i18n.T("tui.sibling_to_confirm"))
			}
			sb.WriteString("\n")
		}
	}
	text := widget.NewLabel(strings.TrimSuffix(sb.String(), "\n"))
	text.Wrapping = fyne.TextWrapWord
	list := container.NewVBox(text)
	var d *dialog.CustomDialog
	var removable []keystore.OwnDevice
	for _, o := range others {
		if o.State != keymodel.Revoked {
			removable = append(removable, o)
		}
	}
	if len(removable) > 0 {
		pick := widget.NewLabel(i18n.T("devices.pick_title"))
		pick.Wrapping = fyne.TextWrapWord
		list.Add(pick)
		for _, o := range removable {
			list.Add(hug(widget.NewButton(wb(st.Win, ownDeviceName(o)), func() {
				d.Hide()
				askRemoveKind(st, o)
			})))
		}
	}
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.7))
	back := widget.NewButton("<", func() { d.Hide() })
	d = dialog.NewCustomWithoutButtons(i18n.T("android.known_devices_title"), container.NewBorder(hug(back), nil, nil, nil, scroll), st.Win)
	d.Show()
}

// pickerPopup shows one button per label; a tap closes it and runs
// onPick with the index.
func pickerPopup(st *appstate.State, title string, labels []string, onPick func(i int)) {
	var d dialog.Dialog
	list := container.NewVBox()
	for i, label := range labels {
		btn := widget.NewButton(wb(st.Win, label), func() {
			d.Hide()
			onPick(i)
		})
		list.Add(hug(btn))
	}
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d = dialog.NewCustom(title, i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}

// startRemoteNuke picks a sibling, asks confirmation and the device
// network password, and hands the command to the device channel (the
// touch equivalent of /sec-remote-nuke).
func startRemoteNuke(st *appstate.State) {
	title := i18n.T("android.remote_nuke_title")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_remote_nuke_unavailable"))
		return
	}
	d, ok := st.Session.Devices()
	if !ok || len(d.Siblings) == 0 {
		showInfo(title, i18n.T("tui.err_remote_nuke_no_known_devices"), st.Win)
		return
	}
	siblings := d.Siblings
	labels := make([]string, len(siblings))
	for i, s := range siblings {
		labels[i] = siblingName(s)
	}
	pickerPopup(st, title, labels, func(i int) {
		target := siblings[i]
		name := labels[i]
		showConfirm(title, fmt.Sprintf(i18n.T("android.remote_nuke_confirm"), name), func(ok bool) {
			if !ok {
				return
			}
			askNetPassword(st, title, func(password string) error {
				if st.Device == nil {
					return errors.New(i18n.T("tui.err_remote_nuke_unavailable"))
				}
				if err := st.Device.IssueRemoteNuke(target.DeviceID, password); err != nil {
					return err
				}
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), name))
				return nil
			})
		}, st.Win)
	})
}

// startDetach picks a sibling, asks confirmation and the device network
// password, and asks to detach it from the device network (the touch
// equivalent of /sec-device-detach).
func startDetach(st *appstate.State) {
	title := i18n.T("android.detach_title")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_remote_nuke_unavailable"))
		return
	}
	d, ok := st.Session.Devices()
	if !ok || len(d.Siblings) == 0 {
		showInfo(title, i18n.T("tui.err_remote_nuke_no_known_devices"), st.Win)
		return
	}
	siblings := d.Siblings
	labels := make([]string, len(siblings))
	for i, s := range siblings {
		labels[i] = siblingName(s)
	}
	pickerPopup(st, title, labels, func(i int) {
		target := siblings[i]
		name := labels[i]
		showConfirm(title, fmt.Sprintf(i18n.T("android.detach_confirm"), name), func(ok bool) {
			if !ok {
				return
			}
			askNetPassword(st, title, func(password string) error {
				if st.Device == nil {
					return errors.New(i18n.T("tui.err_remote_nuke_unavailable"))
				}
				if err := st.Device.DetachSibling(target.DeviceID, password); err != nil {
					return err
				}
				st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.detach_asked"), name))
				return nil
			})
		}, st.Win)
	})
}

// startAlertDone picks an open alert this device has not marked done,
// asks confirmation and sets this device to state 1 on it (the touch
// equivalent of /sec-alert-done).
func startAlertDone(st *appstate.State) {
	title := i18n.T("android.alert_done_title")
	var pending []devicenet.AlertInfo
	if st.Device != nil {
		pending = devicenet.PendingAlerts(devicenet.OpenAlerts(st.Session))
	}
	if len(pending) == 0 {
		showInfo(title, i18n.T("tui.err_alert_done_none"), st.Win)
		return
	}
	labels := make([]string, len(pending))
	for i, a := range pending {
		line := a.Label
		if !a.Ts.IsZero() {
			line += " · " + a.Ts.Local().Format("2006-01-02 15:04")
		}
		labels[i] = line + " · " + fmt.Sprintf(i18n.T("tui.alert_done_progress"), a.Done, a.Total)
	}
	pickerPopup(st, title, labels, func(i int) {
		a := pending[i]
		showConfirm(title, fmt.Sprintf(i18n.T("android.alert_done_confirm"), a.Label), func(ok bool) {
			if !ok || st.Device == nil {
				return
			}
			closed, err := st.Device.MarkAlertDone(a.TargetID)
			if err != nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
				return
			}
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.alert_done_marked"), a.Label))
			if closed {
				st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.alert_closed"), a.Label))
			}
		}, st.Win)
	})
}

// removeSinceLayout is how the time of a seizure is typed.
const removeSinceLayout = "2006-01-02 15:04"

// startDeviceRemove picks a device of the own graph, asks its state and,
// for a lost or seized one, since when, then asks to remove it (the touch
// equivalent of /sec-device-remove).
func startDeviceRemove(st *appstate.State) {
	title := i18n.T("android.remove_title")
	var list []keystore.OwnDevice
	for _, d := range st.KS.OwnDevices() {
		if d.State != keymodel.Revoked {
			list = append(list, d)
		}
	}
	if len(list) == 0 {
		showInfo(title, i18n.T("tui.err_remove_none"), st.Win)
		return
	}
	labels := make([]string, len(list))
	for i, d := range list {
		labels[i] = ownDeviceName(d)
		if d.Removal > 0 {
			labels[i] += "  " + fmt.Sprintf(i18n.T("tui.remove_requested"), d.Removal, d.Threshold)
		}
	}
	pickerPopup(st, title, labels, func(i int) {
		askRemoveKind(st, list[i])
	})
}

// askRemoveKind asks the state of target: in use (nothing to do), no
// longer in use or broken, or lost or seized.
func askRemoveKind(st *appstate.State, target keystore.OwnDevice) {
	var d dialog.Dialog
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.remove_kind_title"), ownDeviceName(target)))
	prompt.Wrapping = fyne.TextWrapWord
	hint := widget.NewLabel(i18n.T("tui.remove_kind_hint"))
	hint.Wrapping = fyne.TextWrapWord
	inUse := widget.NewButton(wb(st.Win, i18n.T("tui.root_sub_in_use")), func() { d.Hide() })
	dismissed := widget.NewButton(wb(st.Win, i18n.T("tui.remove_kind_dismissed")), func() {
		d.Hide()
		doRemove(st, target, keymodel.Dismissed, time.Time{})
	})
	seized := widget.NewButton(wb(st.Win, i18n.T("tui.remove_kind_seized")), func() {
		d.Hide()
		startSeized(st, target)
	})
	d = dialog.NewCustom(i18n.T("android.remove_title"), i18n.T("android.cancel"), container.NewVBox(prompt, hug(inUse), hug(dismissed), hug(seized), hint), st.Win)
	d.Show()
}

// askRemoveSinceFrom asks since when target is no longer in the user's
// hands, showing below the devices that time would make to confirm
// again, proposing from (the time already given with another identity;
// zero proposes now).
func askRemoveSinceFrom(st *appstate.State, target keystore.OwnDevice, from time.Time) {
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.remove_since_prompt"), ownDeviceName(target)))
	prompt.Wrapping = fyne.TextWrapWord
	entry := widget.NewEntry()
	if from.IsZero() {
		from = time.Now()
	}
	entry.SetText(from.Local().Format(removeSinceLayout))
	preview := widget.NewLabel("")
	preview.Wrapping = fyne.TextWrapWord
	hint := widget.NewLabel(i18n.T("tui.remove_since_hint"))
	hint.Wrapping = fyne.TextWrapWord
	update := func(text string) {
		since, err := time.ParseInLocation(removeSinceLayout, strings.TrimSpace(text), time.Local)
		if err != nil {
			preview.SetText(i18n.T("tui.err_remove_since"))
			return
		}
		after := st.KS.RemovalPreview(target.ID, since)
		if len(after) == 0 {
			preview.SetText(i18n.T("tui.remove_since_none"))
			return
		}
		lines := []string{i18n.T("tui.remove_since_list")}
		for _, d := range after {
			line := ownDeviceName(d)
			if !d.Entered.IsZero() {
				line = fmt.Sprintf(i18n.T("tui.remove_since_entry"), line, d.Entered.Local().Format(removeSinceLayout))
			}
			lines = append(lines, line)
		}
		preview.SetText(strings.Join(lines, "\n"))
	}
	entry.OnChanged = update
	update(entry.Text)
	dialog.NewCustomConfirm(i18n.T("android.remove_title"), i18n.T("android.ok"), i18n.T("android.cancel"), container.NewVBox(prompt, entry, preview, hint), func(ok bool) {
		if !ok {
			return
		}
		since, err := time.ParseInLocation(removeSinceLayout, strings.TrimSpace(entry.Text), time.Local)
		if err != nil || since.After(time.Now()) {
			st.AppendConsoleError(i18n.T("tui.err_remove_since"))
			askRemoveSinceFrom(st, target, from)
			return
		}
		doRemove(st, target, keymodel.Seized, since)
	}, st.Win).Show()
}

// doRemove asks to remove target and reports how far the removal is.
func doRemove(st *appstate.State, target keystore.OwnDevice, kind keymodel.RemovalKind, since time.Time) {
	if err := security.RequestRemoval(st, target.ID, kind, since); err != nil {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_remove"), err))
		return
	}
	if kind == keymodel.Seized && len(target.Sibling) > 0 {
		if err := st.Session.MarkSeized(st.KsPath, target.Sibling, since); err != nil {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_remove"), err))
		}
	}
	n, s := target.Removal+1, target.Threshold
	for _, d := range st.KS.OwnDevices() {
		if d.ID == target.ID {
			n, s = d.Removal, d.Threshold
		}
	}
	st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.remove_progress"), ownDeviceName(target), n, s))
	if kind == keymodel.Seized {
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.seized_done"), ownDeviceName(target)))
	}
	if n >= s {
		return
	}
	outlook := st.KS.RemovalOutlookFor(target.ID)
	if outlook.Possible >= s {
		st.AppendConsoleEvent(i18n.T("tui.remove_need_more"))
		return
	}
	// Not enough devices to complete it: what follows, and the choice, as
	// cmdRequestRemoval in the TUI.
	name := ownDeviceName(target)
	if kind == keymodel.Dismissed {
		need := 2*s - 1
		missing := max(need-outlook.Possible, 1)
		date := "?"
		if !outlook.Expiry.IsZero() {
			date = outlook.Expiry.Local().Format("2006-01-02 15:04")
		}
		text := fmt.Sprintf(i18n.T("tui.remove_short_dismissed"), name, n, s, name, date, st.KS.Username, need, missing)
		choiceDialog(st, i18n.T("android.remove_title"), text, []string{i18n.T("tui.remove_short_add_option"), i18n.T("tui.remove_short_ok_option")}, func(c int) {
			if c == 0 {
				st.AppendConsoleEvent(i18n.T("tui.remove_short_add_device"))
			}
		}, nil)
		return
	}
	text := fmt.Sprintf(i18n.T("tui.remove_short_seized"), name, n, s, name)
	choiceDialog(st, i18n.T("android.remove_title"), text, []string{i18n.T("android.rotate_key_button"), i18n.T("tui.remove_short_later_option")}, func(c int) {
		if c == 0 {
			startRootSubstitution(st)
			return
		}
		st.AppendConsoleEvent(i18n.T("tui.remove_short_later"))
	}, nil)
}

// ownDeviceName is how a device of the own graph is named: its label,
// or its fingerprint when this device knows no label for it.
func ownDeviceName(d keystore.OwnDevice) string {
	if d.Label != "" {
		return d.Label
	}
	return d.Fingerprint
}

// startDeviceCosign picks something another device asked, sends the
// device that asked the challenge whose code it shows, then asks that
// code (the touch equivalent of /sec-device-cosign).
func startDeviceCosign(st *appstate.State) {
	title := i18n.T("android.cosign_title")
	if st.Device == nil {
		showInfo(title, i18n.T("tui.err_cosign_none"), st.Win)
		return
	}
	dc := st.Device
	items := dc.PendingCosigns(func() {
		if st.Transport != nil {
			devicenet.PushGraphNews(context.Background(), st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
		}
	})
	if len(items) == 0 {
		showInfo(title, i18n.T("tui.err_cosign_none"), st.Win)
		return
	}
	labels := make([]string, len(items))
	for i, c := range items {
		labels[i] = c.Text
	}
	pickerPopup(st, title, labels, func(i int) { cosignWith(st, items[i]) })
}

// cosignWith sends the device whose code confirms item the challenge it
// shows, then asks that code.
func cosignWith(st *appstate.State, item devicenet.Cosign) {
	dc := st.Device
	if dc == nil {
		return
	}
	go func() {
		err := dc.RequestRequesterCode(context.Background(), item.Requester)
		fyne.Do(func() {
			if err != nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_cosign_request"), item.RequesterName, err))
				return
			}
			askCosignCode(st, item)
		})
	}()
}

// startSeized opens the procedure for a lost or seized device at its
// first step: the remote nuke when it is a sibling, then the time of
// the seizure, as startSeized in the TUI.
func startSeized(st *appstate.State, target keystore.OwnDevice) {
	startSeizedFrom(st, target, time.Time{})
}

// startSeizedFrom is startSeized proposing from as the time of the
// seizure, already given with another identity.
func startSeizedFrom(st *appstate.State, target keystore.OwnDevice, from time.Time) {
	if len(target.Sibling) == 0 || st.Device == nil {
		askRemoveSinceFrom(st, target, from)
		return
	}
	title := i18n.T("android.remove_title")
	choiceDialog(st, title, i18n.T("tui.remove_nuke_text"), []string{fmt.Sprintf(i18n.T("tui.remove_nuke_option"), ownDeviceName(target)), i18n.T("tui.remove_nuke_skip")}, func(c int) {
		if c != 0 {
			askRemoveSinceFrom(st, target, from)
			return
		}
		askNetPassword(st, title, func(password string) error {
			if st.Device == nil {
				return errors.New(i18n.T("tui.err_remote_nuke_unavailable"))
			}
			if err := st.Device.IssueRemoteNuke(target.Sibling, password); err != nil {
				return err
			}
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), ownDeviceName(target)))
			askRemoveSinceFrom(st, target, from)
			return nil
		})
	}, nil)
}

// askCosignCode asks the code shown on the device that asked item and,
// when item needs it, the device network password, then confirms item; a
// wrong code asks again.
func askCosignCode(st *appstate.State, item devicenet.Cosign) {
	n := item.RequesterName
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.cosign_code_prompt"), item.Text, n, n, n))
	prompt.Wrapping = fyne.TextWrapWord
	code := widget.NewEntry()
	warning := widget.NewLabel(i18n.T("tui.confirm_code_warning"))
	warning.Wrapping = fyne.TextWrapWord
	content := container.NewVBox(prompt, code, warning)
	pwd := widget.NewPasswordEntry()
	if item.NetPassword {
		pwd.SetPlaceHolder(i18n.T("android.net_password_prompt"))
		content.Add(pwd)
	}
	dialog.NewCustomConfirm(i18n.T("android.cosign_title"), i18n.T("android.ok"), i18n.T("android.cancel"), content, func(ok bool) {
		if !ok {
			return
		}
		typed, password := strings.TrimSpace(code.Text), pwd.Text
		if err := st.Session.CheckRequesterCode(item.Requester, typed); err != nil {
			if errors.Is(err, keystore.ErrConfirmCode) {
				st.AppendConsoleError(i18n.T("tui.err_confirm_code_wrong"))
				askCosignCode(st, item)
				return
			}
			st.AppendConsoleError(err.Error())
			return
		}
		go func() {
			line, err := item.Confirm(password)
			fyne.Do(func() {
				switch {
				case errors.Is(err, keystore.ErrNetPassword):
					st.AppendConsoleError(i18n.T("tui.err_net_password_wrong"))
				case err != nil:
					st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.generic_error"), err))
				default:
					st.AppendConsoleEvent(line)
				}
			})
		}()
	}, st.Win).Show()
}
