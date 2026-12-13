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
	// codes holds the latest confirmation code a sibling asked this
	// device for, shown once the interface is unlocked: a newer request
	// replaces an older one, as on desktop.
	codes [][2]string
	// codeDialog is the confirmation code popup on screen, nil if none.
	codeDialog *dialog.CustomDialog
	// alertDialog is the alert popup on screen, nil if none.
	alertDialog *dialog.CustomDialog
	// alertsShown holds, by hex target DeviceID, the alerts the alert
	// popup already showed in this session.
	alertsShown map[string]bool
}

// alertNotShown reports whether an alert about id waits for the alert
// popup, not shown yet in this session: what happened comes before what
// to do.
func alertNotShown(st *appstate.State, id []byte) bool {
	devicePrompts.mu.Lock()
	defer devicePrompts.mu.Unlock()
	for _, a := range devicenet.PopupAlerts(devicenet.OpenAlerts(st.Session)) {
		if bytes.Equal(a.TargetID, id) && !devicePrompts.alertsShown[hex.EncodeToString(id)] {
			return true
		}
	}
	return false
}

// installDeviceHooks routes the device channel's alert and stale-sibling
// events of st to the interface.
func installDeviceHooks(st *appstate.State) {
	st.ShowAlerts = func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertPending = true
		devicePrompts.mu.Unlock()
		fyne.Do(func() {
			devicePrompts.mu.Lock()
			shown := devicePrompts.alertDialog
			devicePrompts.mu.Unlock()
			if shown != nil {
				// Closing it shows it again with the alerts as they
				// are now (SetOnClosed).
				shown.Hide()
				return
			}
			ShowPendingDevicePrompts(st)
		})
	}
	st.OnSelfConfirmed = func() {
		fyne.Do(func() {
			st.AppendConsoleEvent(i18n.T("devices.self_confirmed"))
			showInfo(i18n.T("android.confirm_title"), i18n.T("devices.self_confirmed"), st.Win)
		})
	}
	st.OnConfirmHint = func(label string) {
		fyne.Do(func() {
			text := i18n.T("devices.confirm_hint", label)
			st.AppendConsoleEvent(text)
			showInfo(i18n.T("android.confirm_title"), text, st.Win)
		})
	}
	st.OnConfirmCode = func(from, code string) {
		devicePrompts.mu.Lock()
		devicePrompts.codes = [][2]string{{from, code}}
		devicePrompts.mu.Unlock()
		fyne.Do(func() {
			devicePrompts.mu.Lock()
			shown := devicePrompts.codeDialog
			devicePrompts.mu.Unlock()
			if shown != nil {
				// Closing it shows the new code (SetOnClosed).
				shown.Hide()
				return
			}
			ShowPendingDevicePrompts(st)
		})
	}
}

// resetDevicePrompts forgets the questions of the identity the session
// ran with: the device-channel prompts, the questions at the end of a
// probe cycle (open or put off) and the restore question.
func resetDevicePrompts() {
	devicePrompts.mu.Lock()
	devicePrompts.alertPending = false
	devicePrompts.codes = nil
	devicePrompts.codeDialog = nil
	devicePrompts.alertDialog = nil
	devicePrompts.alertsShown = nil
	devicePrompts.mu.Unlock()
	probeAskOpen = false
	probeAskLater = map[string]bool{}
	restoreAskOpen = false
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
	d = dialog.NewCustomWithoutButtons(i18n.T("tui.alert_popup_title"), armAfterBlock(container.NewBorder(hug(back), nil, nil, nil, scroll), back), st.Win)
	d.SetOnClosed(func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertShowing = false
		if devicePrompts.alertDialog == d {
			devicePrompts.alertDialog = nil
		}
		devicePrompts.mu.Unlock()
		ShowPendingDevicePrompts(st)
	})
	devicePrompts.mu.Lock()
	devicePrompts.alertDialog = d
	if devicePrompts.alertsShown == nil {
		devicePrompts.alertsShown = map[string]bool{}
	}
	for _, a := range alerts {
		devicePrompts.alertsShown[hex.EncodeToString(a.TargetID)] = true
	}
	devicePrompts.mu.Unlock()
	d.Show()
}

// showConfirmCode shows the confirmation code a sibling asked this
// device for, without naming the identity.
func showConfirmCode(st *appstate.State, from, code string) {
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	body := leftAlignedMessage(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), from, code) + "\n\n" + i18n.T("android.confirm_code_shown_hint"))
	d = dialog.NewCustomWithoutButtons(i18n.T("android.confirm_title"), armAfterBlock(container.NewBorder(hug(back), nil, nil, nil, body), back), st.Win)
	d.SetOnClosed(func() {
		devicePrompts.mu.Lock()
		devicePrompts.alertShowing = false
		if devicePrompts.codeDialog == d {
			devicePrompts.codeDialog = nil
		}
		devicePrompts.mu.Unlock()
		ShowPendingDevicePrompts(st)
	})
	devicePrompts.mu.Lock()
	devicePrompts.codeDialog = d
	devicePrompts.mu.Unlock()
	d.Show()
}

// startDeviceConfirm picks a sibling to confirm, sends it the challenge
// whose code it shows, then asks the code read on its screen and the
// device network password (the touch equivalent of /dev-confirm).
func startDeviceConfirm(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
	title := i18n.T("android.confirm_title")
	if st.Device == nil {
		st.AppendConsoleError(i18n.T("tui.err_confirm_none"))
		return
	}
	var pending []keystore.SiblingEntry
	if d, ok := st.Session.Devices(); ok {
		confirmable := st.Session.ConfirmableByCode()
		for _, s := range d.Siblings {
			if confirmable[string(s.DeviceID)] {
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
	if w := devicenet.EnvelopesWarning(st.KS, st.Config.SiblingUpdateEnvelopesOrDefault()); w != "" {
		envelopes := widget.NewLabel(w)
		envelopes.Wrapping = fyne.TextWrapWord
		content.Add(envelopes)
	}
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
					showInfo(i18n.T("android.confirm_title"), fmt.Sprintf(i18n.T("tui.sibling_confirmed"), name), st.Win)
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

// showDevicesList is the touch equivalent of /dev-list: first the
// current situation (this device, the file's sibling network with each
// sibling's latest sign of life, the code to leave it), then one row per
// other device of the identity, a button with its name and beside it its
// state, latest sign of life and fingerprint, a tap asking its state;
// then the help (how to confirm, how a new device enters the network,
// loss and theft, the devices missing).
func showDevicesList(st *appstate.State) {
	var siblings []keystore.SiblingEntry
	leaveCode := ""
	if d, ok := st.Session.Devices(); ok {
		siblings, leaveCode = d.Siblings, d.LeaveCode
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
	others := ownDevicesNow(st)
	sum := st.KS.OwnSummaryNow()
	var removable, revoked []keystore.OwnDevice
	for _, o := range others {
		if o.State == keymodel.Revoked {
			revoked = append(revoked, o)
		} else {
			removable = append(removable, o)
		}
	}

	// Situation: this device and the revoked ones (the others are the
	// rows below), the sibling network, the code to leave it.
	var sb strings.Builder
	sb.WriteString(strings.Join(devicenet.IdentityLines(sum, revoked, note), "\n") + "\n\n")
	if len(siblings) > 0 {
		sb.WriteString(i18n.T("tui.siblings_list_title") + "\n\n")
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
		sb.WriteString("\n")
	}
	if leaveCode != "" {
		sb.WriteString(devicenet.LeaveCodeLine(leaveCode, LeaveCodeWhere()) + "\n\n")
	}
	situation := widget.NewLabel(strings.TrimSuffix(sb.String(), "\n"))
	situation.Wrapping = fyne.TextWrapWord
	list := container.NewVBox(situation)

	var d *dialog.CustomDialog
	if len(removable) > 0 {
		pick := widget.NewLabel(i18n.T("devices.pick_title"))
		pick.Wrapping = fyne.TextWrapWord
		list.Add(pick)
		names := devicenet.DeviceNames(sum, others)
		for _, o := range removable {
			detail := devicenet.DeviceDetail(o, names)
			if n := note(o); n != "" {
				detail += "  " + n
			}
			if o.Removal > 0 {
				detail += "  " + fmt.Sprintf(i18n.T("tui.remove_requested"), o.Removal, o.Threshold)
			}
			if o.Fingerprint != "" {
				detail += "\n" + i18n.T("devices.fingerprint", o.Fingerprint)
			}
			text := widget.NewLabel(detail)
			text.Wrapping = fyne.TextWrapWord
			// The name wraps within about half the width, the rest is for
			// the text beside it.
			btn := widget.NewButton(wbReserve(st.Win, ownDeviceName(o), st.Win.Canvas().Size().Width*0.45), func() {
				d.Hide()
				askRemoveKind(st, o)
			})
			list.Add(widget.NewSeparator())
			list.Add(container.NewBorder(nil, nil, container.NewCenter(btn), nil, text))
		}
		list.Add(widget.NewSeparator())
	}

	// Help.
	var help []string
	if guide := devicenet.ConfirmGuideLines(sum, others, len(siblings) > 0, IndoorSyncName(), ConfirmName()); len(guide) > 0 {
		help = append(help, strings.Join(guide, "\n"))
	}
	backupPath := i18n.T("android.app_settings_title") + " → " + i18n.T("android.settings_section_identity") + " → " + i18n.T("android.backup_title")
	steps := i18n.T("devices.add_steps_android", backupPath, i18n.T("android.wizard_restore"), i18n.T("android.restore_still_have_yes"),
		strings.TrimSpace(i18n.T("restore.still_have_device")), i18n.T("android.confirm_title"), i18n.T("android.indoor_sync_button"))
	help = append(help, strings.Join(devicenet.AddDeviceLines(steps), "\n"))
	help = append(help, strings.Join(devicenet.CaseHelpLines(sum), "\n"))
	helpLabel := widget.NewLabel(strings.Join(help, "\n\n"))
	helpLabel.Wrapping = fyne.TextWrapWord
	list.Add(helpLabel)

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
	if refuseOffline(st) {
		return
	}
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
			own := keystore.OwnDevice{Label: name, Sibling: append([]byte(nil), target.DeviceID...)}
			for _, d := range st.KS.OwnDevices() {
				if bytes.Equal(d.Sibling, target.DeviceID) && d.State != keymodel.Revoked {
					own = d
				}
			}
			askNetPassword(st, title, func(password string) error {
				return nukeThenSince(st, own, time.Time{}, password)
			})
		}, st.Win)
	})
}

// startDetach picks a sibling, asks confirmation and the device network
// password, and asks to detach it from the device network (the touch
// equivalent of /dev-detach).
func startDetach(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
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
	if refuseOffline(st) {
		return
	}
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
// equivalent of /dev-remove).
func startDeviceRemove(st *appstate.State) {
	title := i18n.T("android.remove_title")
	var list []keystore.OwnDevice
	for _, d := range ownDevicesNow(st) {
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
		labels[i] = deviceButtonLabel(d)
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
	inUse := widget.NewButton(wb(st.Win, i18n.T("tui.root_sub_in_use")), func() {
		d.Hide()
		if st.Device == nil || !st.KS.HasOwnRemoval(target.ID) {
			return
		}
		item, ok := st.Device.KeepCosign(target)
		if !ok {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(target)))
			return
		}
		cosignWith(st, item)
	})
	dismissed := widget.NewButton(wb(st.Win, i18n.T("tui.remove_kind_dismissed")), func() {
		d.Hide()
		dismiss(st, target)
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
func askRemoveSinceFrom(st *appstate.State, target keystore.OwnDevice, from time.Time, nuke func(since time.Time) error) {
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
		var lines []string
		if after := st.KS.RemovalPreview(target.ID, since); len(after) == 0 {
			lines = append(lines, i18n.T("tui.remove_since_none"))
		} else {
			lines = append(lines, i18n.T("tui.remove_since_list"))
			for _, d := range after {
				line := ownDeviceName(d)
				if !d.Entered.IsZero() {
					line = fmt.Sprintf(i18n.T("tui.remove_since_entry"), line, d.Entered.Local().Format(removeSinceLayout))
				}
				lines = append(lines, line)
			}
		}
		if len(target.Sibling) > 0 && st.Session != nil {
			if names := st.Session.NetSeizedAfter(target.Sibling, since); len(names) > 0 {
				lines = append(lines, "", i18n.T("devices.net_since_list"))
				lines = append(lines, names...)
			}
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
			askRemoveSinceFrom(st, target, from, nuke)
			return
		}
		if nuke != nil {
			if err := nuke(since); err != nil {
				st.AppendConsoleError(err.Error())
				return
			}
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), ownDeviceName(target)))
			if target.ID == (keymodel.KeyID{}) {
				return
			}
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
		text := fmt.Sprintf(i18n.T(devicenet.MissingKey("tui.remove_short_dismissed", missing)), name, n, s, name, date, st.KS.Username, need, missing)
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
// code (the touch equivalent of /dev-cosign).
func startDeviceCosign(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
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

// dismiss handles the answer "no longer in use or broken" about target,
// as cmdDismiss in the TUI: a device that answers now confirms it with
// its code; one heard from within sibling_detach_after but silent now
// asks the user to type its code or state that it is broken; any other
// is asked at once.
func dismiss(st *appstate.State, target keystore.OwnDevice) {
	kind := devicenet.DismissDirect
	var lastSeen time.Time
	if st.Device != nil {
		kind, lastSeen = st.Device.DismissCheck(target.Sibling)
	}
	withCode := func() {
		item, ok := devicenet.CodeCosign(target)
		if !ok {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(target)))
			return
		}
		// Once the code matched, the removal follows as without a code.
		item.Confirm = func(string) (string, error) {
			fyne.Do(func() { doRemove(st, target, keymodel.Dismissed, time.Time{}) })
			return "", nil
		}
		cosignWith(st, item)
	}
	switch kind {
	case devicenet.DismissCode:
		withCode()
		return
	case devicenet.DismissAsk:
		choiceDialog(st, i18n.T("android.remove_title"), devicenet.DismissAskLine(target, lastSeen),
			[]string{i18n.T("devices.dismiss_type_code"), i18n.T("devices.dismiss_broken"), i18n.T("tui.remove_short_later_option")}, func(c int) {
				switch c {
				case 0:
					withCode()
				case 1:
					doRemove(st, target, keymodel.Dismissed, time.Time{})
				}
			}, nil)
		return
	}
	doRemove(st, target, keymodel.Dismissed, time.Time{})
}

// startSeized opens the procedure for a lost or seized device at its
// first step: the remote nuke when it is a sibling, then the time of
// the seizure, as startSeized in the TUI.
func startSeized(st *appstate.State, target keystore.OwnDevice) {
	startSeizedFrom(st, target, time.Time{})
}

// isSiblingNow reports whether id is in this device's network now, so
// that a remote nuke can reach it: a device that left, or was detached,
// is out of reach.
func isSiblingNow(st *appstate.State, id []byte) bool {
	d, ok := st.Session.Devices()
	if !ok {
		return false
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return true
		}
	}
	return false
}

// startSeizedFrom is startSeized proposing from as the time of the
// seizure, already given with another identity. For a device out of the
// sibling network, in place of the remote nuke, it says where to destroy
// it from.
func startSeizedFrom(st *appstate.State, target keystore.OwnDevice, from time.Time) {
	title := i18n.T("android.remove_title")
	if st.Device == nil {
		askRemoveSinceFrom(st, target, from, nil)
		return
	}
	if len(target.Sibling) == 0 || !isSiblingNow(st, target.Sibling) {
		name := ownDeviceName(target)
		choiceDialog(st, title, fmt.Sprintf(i18n.T("tui.remove_nuke_outside"), name, title, name), []string{i18n.T("tui.remove_nuke_skip")}, func(int) {
			askRemoveSinceFrom(st, target, from, nil)
		}, nil)
		return
	}
	choiceDialog(st, title, i18n.T("tui.remove_nuke_text"), []string{fmt.Sprintf(i18n.T("tui.remove_nuke_option"), ownDeviceName(target)), i18n.T("tui.remove_nuke_skip")}, func(c int) {
		if c != 0 {
			askRemoveSinceFrom(st, target, from, nil)
			return
		}
		askNetPassword(st, title, func(password string) error {
			return nukeThenSince(st, target, from, password)
		})
	}, nil)
}

// nukeThenSince checks the order and the network password, then asks since when
// target is no longer in the user's possession; confirming it issues the
// remote nuke with that time, then asks the removal, as nukeThenSince in
// the TUI.
func nukeThenSince(st *appstate.State, target keystore.OwnDevice, from time.Time, password string) error {
	if st.Device == nil {
		return errors.New(i18n.T("tui.err_remote_nuke_unavailable"))
	}
	if err := st.Session.CheckRemoteNuke(password, target.Sibling); err != nil {
		return err
	}
	dc := st.Device
	// then of askNetPassword runs off the interface goroutine.
	fyne.Do(func() {
		askRemoveSinceFrom(st, target, from, func(since time.Time) error {
			return dc.IssueRemoteNuke(target.Sibling, password, since)
		})
	})
	return nil
}

// askCosignCode asks the code shown on the device that asked item and,
// when item needs it, the device network password, then confirms item; a
// wrong code asks again.
func askCosignCode(st *appstate.State, item devicenet.Cosign) {
	n := item.RequesterName
	text := fmt.Sprintf(i18n.T("tui.cosign_code_prompt"), item.Text, n, n, n)
	if item.Prompt != "" {
		text = item.Prompt
	}
	prompt := widget.NewLabel(text)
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
		check := func(code string) error { return st.Session.CheckRequesterCode(item.Requester, code) }
		if item.Check != nil {
			check = item.Check
		}
		if err := check(typed); err != nil {
			if errors.Is(err, keymodel.ErrChallengeExhausted) && item.Check != nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("devices.err_leave_code_exhausted"), item.RequesterName))
				return
			}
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
				case line != "":
					st.AppendConsoleEvent(line)
				}
			})
		}()
	}, st.Win).Show()
}

// deviceButtonLabel is the text of the button choosing a device of the
// own graph: its name, what devicenet.DeviceStatus says of it, and how
// far a removal of it is, as the device lines of /dev-list.
func deviceButtonLabel(d keystore.OwnDevice) string {
	label := ownDeviceName(d)
	if s := devicenet.DeviceStatus(d); s != "" {
		label += " · " + s
	}
	if d.Removal > 0 {
		label += "  " + fmt.Sprintf(i18n.T("tui.remove_requested"), d.Removal, d.Threshold)
	}
	return label
}

// ownDevicesNow returns the other devices of the own graph, each
// device's latest sign of life raised to its sibling heartbeat.
func ownDevicesNow(st *appstate.State) []keystore.OwnDevice {
	devs := st.KS.OwnDevices()
	var siblings []keystore.SiblingEntry
	if d, ok := st.Session.Devices(); ok {
		siblings = d.Siblings
	}
	devicenet.RaiseLastSign(devs, func(id []byte) time.Time {
		for _, s := range siblings {
			if bytes.Equal(s.DeviceID, id) {
				return s.LastSeen
			}
		}
		return time.Time{}
	})
	return devs
}
