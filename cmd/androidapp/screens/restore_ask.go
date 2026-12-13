package screens

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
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

// restoreAskOpen: the questions after a restore are on screen.
var restoreAskOpen bool

// startRestoreAsk asks, after a restore with no other device left, the
// state of each other device of the identity and whether some device is
// missing, as restoreAskTrigger in tui.go. A device in use stops the
// questions; a device lost or seized goes on to the substitution of the
// identity's key; otherwise the key stays and the contacts confirm this
// device out of band. Closed without an answer, they come back at the
// next probe cycle.
func startRestoreAsk(st *appstate.State) {
	if restoreAskOpen || st.KS == nil || !st.KS.RestoreAskReady() {
		return
	}
	restoreAskOpen = true
	devs := st.KS.RestoreAskDevices()
	lost := false
	var dismissed []keymodel.KeyID
	var ask func(i int)
	finish := func() {
		restoreAskOpen = false
		st.KS.RestoreAskDone(!lost)
		_ = st.SaveKS()
		if !lost {
			// Once this device is confirmed in the own graph, each device
			// no longer in use or broken gets its removal request, as from
			// the devices list.
			for _, id := range dismissed {
				if err := security.RequestRemoval(st, id, keymodel.Dismissed, time.Time{}); err != nil {
					st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_remove"), err))
				}
			}
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.restore_ask_dismissed"), st.KS.OwnFingerprint()))
			return
		}
		st.AppendConsoleEvent(i18n.T("tui.restore_ask_replace"))
		startRootSubstitutionWith(st, false)
	}
	ask = func(i int) {
		if i == len(devs) {
			choiceDialog(st, i18n.T("android.restore_ask_title"), i18n.T("tui.restore_ask_extra"), []string{i18n.T("tui.restore_ask_extra_no"), i18n.T("tui.restore_ask_extra_yes")}, func(c int) {
				if c == 1 {
					lost = true
				}
				finish()
			}, func() { restoreAskOpen = false })
			return
		}
		text := fmt.Sprintf(i18n.T("tui.root_sub_state_title"), ownDeviceLabel(devs[i]))
		if devs[i].BackupOrigin {
			text = fmt.Sprintf(i18n.T("tui.restore_ask_state_origin"), ownDeviceLabel(devs[i]))
		}
		if i == 0 {
			text = i18n.T("tui.restore_ask_intro") + "\n\n" + text
		}
		choiceDialog(st, i18n.T("android.restore_ask_title"), text, []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.cosign_kind_dismissed"), i18n.T("tui.cosign_kind_seized")}, func(c int) {
			switch c {
			case 0:
				restoreAskOpen = false
				st.KS.RestoreAskDone(false)
				_ = st.SaveKS()
				name := ownDeviceLabel(devs[i])
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.restore_ask_in_use"), name, name))
				return
			case 1:
				dismissed = append(dismissed, devs[i].ID)
			case 2:
				lost = true
			}
			ask(i + 1)
		}, func() { restoreAskOpen = false })
	}
	ask(0)
}

// choiceDialog shows a question that opened by itself: title, text and one
// button per option, plus Cancel, shown after the keyboard block; onPick
// runs with the option tapped, onCancel with Cancel.
func choiceDialog(st *appstate.State, title, text string, options []string, onPick func(int), onCancel func()) {
	label := widget.NewLabel(text)
	label.Wrapping = fyne.TextWrapWord
	scroll := container.NewVScroll(label)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.4))
	all := append(append([]string(nil), options...), i18n.T("android.cancel"))
	autoAskDialog(st, title, scroll, all, func(c int) {
		if c < len(options) {
			onPick(c)
			return
		}
		if onCancel != nil {
			onCancel()
		}
	})
}

// startContactDeviceChoice shows the fingerprints of contact pub's
// devices to confirm and confirms the one the user picks after the
// out-of-band comparison, or none (the touch equivalent of /sec-verify
// on such a contact).
func startContactDeviceChoice(st *appstate.State, pub []byte, name string, done func()) {
	devs := st.KS.ContactDevicesToConfirm(pub)
	if len(devs) == 0 {
		return
	}
	intro := widget.NewLabel(fmt.Sprintf(i18n.T("tui.dev_choice_title"), name, name))
	intro.Wrapping = fyne.TextWrapWord
	list := container.NewVBox(intro)
	var d dialog.Dialog
	pick := func(dev *keystore.ContactDevice) {
		d.Hide()
		if dev == nil {
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.dev_choice_none"), name))
			return
		}
		if err := st.KS.ConfirmContactDevice(pub, dev.ID); err != nil {
			ShowCopyableError(err, st)
			return
		}
		_ = st.SaveKS()
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.dev_choice_done"), name))
		if done != nil {
			done()
		}
	}
	for i := range devs {
		dev := devs[i]
		fp := widget.NewLabel(fmt.Sprintf(i18n.T("tui.dev_choice_fingerprint"), i+1, dev.Fingerprint))
		fp.Wrapping = fyne.TextWrapWord
		fp.TextStyle = fyne.TextStyle{Monospace: true}
		list.Add(fp)
		list.Add(hug(widget.NewButton(wb(st.Win, fmt.Sprintf(i18n.T("tui.dev_choice_option"), i+1)), func() { pick(&dev) })))
	}
	list.Add(hug(widget.NewButton(wb(st.Win, i18n.T("tui.dev_choice_none_option")), func() { pick(nil) })))
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.6))
	d = dialog.NewCustom(i18n.T("android.dev_choice_title"), i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}

// probeAskOpen: a question of askAfterProbe is on screen; probeAskLater
// holds the ones put off in this session.
var (
	probeAskOpen  bool
	probeAskLater = map[string]bool{}
)

// askAfterProbe opens the first question due at the end of a probe cycle
// and not put off, as the questions at the end of a probe cycle in the
// TUI: a lower threshold, a sibling that destroyed itself (once the
// alert popup about it was shown), a device to confirm again after a
// seizure, a device back after a silence, a former sibling that left
// the network on its own, a device that refused its removal.
func askAfterProbe(st *appstate.State) {
	if probeAskOpen || st.KS == nil {
		return
	}
	ks := st.KS
	title := i18n.T("android.known_devices_title")
	later := i18n.T("tui.remove_short_later_option")
	open := func(key, text string, options []string, pick func(int)) {
		probeAskOpen = true
		choiceDialog(st, title, text, append(options, later), func(c int) {
			probeAskOpen = false
			if c == len(options) {
				probeAskLater[key] = true
				return
			}
			pick(c)
		}, func() {
			probeAskOpen = false
			probeAskLater[key] = true
		})
	}
	saved := func() {
		if err := st.SaveKS(); err != nil {
			ShowCopyableError(err, st)
			return
		}
		if st.Device != nil {
			st.Device.Saved()
		}
	}
	if n, ok := ks.ThresholdProposal(); ok && !probeAskLater["threshold"] {
		sum := ks.OwnSummaryNow()
		open("threshold", fmt.Sprintf(i18n.T("tui.threshold_propose"), sum.Valid, sum.Threshold, n, sum.Threshold),
			[]string{fmt.Sprintf(i18n.T("tui.threshold_propose_option"), n)}, func(int) {
				if err := ks.ProposeThreshold(n); err != nil {
					ShowCopyableError(err, st)
					return
				}
				saved()
				st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.threshold_proposed"), n))
			})
		return
	}
	if st.Session != nil {
		for _, x := range ks.SelfDestroyedAsks(st.Session.SelfDestroyedList()) {
			x := x
			if alertNotShown(st, x.DeviceID) {
				continue
			}
			probeAskOpen = true
			choiceDialog(st, title, devicenet.SelfDestroyedLine(st.Session, x), []string{i18n.T("tui.self_destroyed_ok"), i18n.T("tui.self_destroyed_passwords")}, func(c int) {
				probeAskOpen = false
				ks.SelfDestroyedSeen(x.DeviceID)
				saved()
				if c == 1 {
					showPasswordChoice(fyne.CurrentApp(), st)
				}
			}, func() { probeAskOpen = false })
			return
		}
		for _, a := range ks.SeizedAsks(st.Session.SeizedMarks()) {
			a := a
			key := "seized:" + a.Device.ID.String()
			if probeAskLater[key] {
				continue
			}
			open(key, fmt.Sprintf(i18n.T("tui.seized_other_text"), ownDeviceName(a.Device), a.Since.Local().Format(removeSinceLayout)), []string{i18n.T("tui.seized_other_confirm")}, func(int) {
				startSeizedFrom(st, a.Device, a.Since)
			})
			return
		}
		for _, r := range st.Session.ReturnedAsks() {
			r := r
			key := "returned:" + hex.EncodeToString(r.DeviceID)
			if probeAskLater[key] {
				continue
			}
			open(key, devicenet.ReturnedLine(st.Session, r), []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.remove_kind_dismissed"), i18n.T("tui.remove_kind_seized")}, func(c int) {
				answerReturned(st, r, c)
			})
			return
		}
		for _, l := range st.Session.LeftAsks() {
			l := l
			key := "left:" + hex.EncodeToString(l.DeviceID)
			d, ok := ownDeviceOfSibling(ks, l.DeviceID)
			if !ok || probeAskLater[key] {
				continue
			}
			open(key, devicenet.LeftLine(l), []string{i18n.T("devices.net_left_mine"), i18n.T("tui.remove_kind_seized")}, func(c int) {
				if c == 0 {
					if st.Device == nil {
						st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(d)))
						return
					}
					askCosignCode(st, st.Device.LeftCosign(l))
					return
				}
				if err := st.Session.LeftDone(st.KsPath, l.DeviceID); err != nil {
					ShowCopyableError(err, st)
					return
				}
				startSeizedFrom(st, d, l.At)
			})
			return
		}
		for _, a := range st.Session.JoinAsks() {
			a := a
			key := "join:" + hex.EncodeToString(a.DeviceID)
			text, ok := devicenet.JoinLine(ks, a)
			if !ok || probeAskLater[key] {
				continue
			}
			open(key, text, []string{i18n.T("tui.reconfirm_mine"), i18n.T("tui.join_refuse")}, func(c int) {
				target := keystore.SiblingEntry{DeviceID: a.DeviceID, Label: a.Label}
				if c == 0 {
					if d, ok := st.Session.Devices(); ok {
						for _, s := range d.Siblings {
							if bytes.Equal(s.DeviceID, a.DeviceID) {
								target = s
							}
						}
					}
					requestConfirmFor(st, target)
					return
				}
				if err := st.Session.RefuseJoin(st.KsPath, a.DeviceID); err != nil {
					ShowCopyableError(err, st)
					return
				}
				st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.join_refused"), siblingName(target)))
			})
			return
		}
	}
	if ask, ok := ks.SelfRemoval(); ok && !probeAskLater["self"] {
		open("self", devicenet.SelfRemovalLine(ask), []string{i18n.T("tui.self_removal_refuse"), i18n.T("tui.self_removal_ok")}, func(c int) {
			if err := ks.AnswerSelfRemoval(c == 0); err != nil {
				ShowCopyableError(err, st)
				return
			}
			saved()
			if c == 0 {
				pushGraphNews(st)
				st.AppendConsoleEvent(i18n.T("tui.self_removal_refused"))
			}
		})
		return
	}
	if st.Device != nil {
		for _, q := range st.Device.RemovalQuestions(func() { pushGraphNews(st) }) {
			q := q
			if probeAskLater[q.Key] {
				continue
			}
			open(q.Key, q.Text, []string{fmt.Sprintf(i18n.T("devices.removal_confirm"), q.Confirm.RequesterName), fmt.Sprintf(i18n.T("devices.removal_keep"), q.TargetName, q.TargetName)}, func(c int) {
				if c == 1 {
					if !q.KeepOK {
						st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), q.TargetName))
						return
					}
					cosignWith(st, q.Keep)
					return
				}
				cosignWith(st, q.Confirm)
			})
			return
		}
	}
	for _, ask := range ks.ReconfirmAsks() {
		ask := ask
		key := "reconfirm:" + ask.Device.ID.String()
		if probeAskLater[key] {
			continue
		}
		open(key, devicenet.ReconfirmLine(ask), []string{i18n.T("tui.reconfirm_mine"), i18n.T("tui.reconfirm_not_mine")}, func(c int) {
			if c == 1 {
				doRemove(st, ask.Device, keymodel.Seized, ask.Since)
				return
			}
			if st.Device == nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(ask.Device)))
				return
			}
			item, ok := st.Device.ReconfirmCosign(ask, func() { pushGraphNews(st) })
			if !ok {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), ownDeviceName(ask.Device)))
				return
			}
			cosignWith(st, item)
		})
		return
	}
	for _, a := range ks.RefusalAlerts() {
		a := a
		key := "refusal:" + a.Device.ID.String()
		if probeAskLater[key] {
			continue
		}
		name := ownDeviceName(a.Device)
		open(key, devicenet.RefusalLine(a), []string{fmt.Sprintf(i18n.T("tui.refusal_with_me"), name), fmt.Sprintf(i18n.T("tui.refusal_not_with_me"), name)}, func(c int) {
			if c == 1 {
				if err := ks.AnswerRefusal(a, false); err != nil {
					ShowCopyableError(err, st)
					return
				}
				saved()
				startSeized(st, a.Device)
				return
			}
			if st.Device == nil {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), name))
				return
			}
			item, ok := st.Device.RefusalCosign(a, func() { pushGraphNews(st) })
			if !ok {
				st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), name))
				return
			}
			cosignWith(st, item)
		})
		return
	}
}

// pushGraphNews sends the news of the own graph to the contacts at once.
func pushGraphNews(st *appstate.State) {
	if st.Transport != nil {
		devicenet.PushGraphNews(context.Background(), st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
	}
}

// ownDeviceOfSibling returns the device of the open identity hosted by
// sibling id, not revoked.
func ownDeviceOfSibling(ks *keystore.Keystore, id []byte) (keystore.OwnDevice, bool) {
	for _, d := range ks.OwnDevices() {
		if bytes.Equal(d.Sibling, id) && d.State != keymodel.Revoked {
			return d, true
		}
	}
	return keystore.OwnDevice{}, false
}

// answerReturned handles the answer about sibling r back after a
// silence, as answerReturned in the TUI.
func answerReturned(st *appstate.State, r keystore.Returned, c int) {
	name := devicenet.SiblingLabel(st.Session, r.DeviceID)
	switch c {
	case 0:
		if st.Device == nil {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.reconfirm_no_code"), name))
			return
		}
		cosignWith(st, st.Device.ReturnedCosign(r))
		return
	case 1:
		choiceDialog(st, i18n.T("android.known_devices_title"), fmt.Sprintf(i18n.T("tui.returned_on"), name, name), []string{i18n.T("tui.remove_kind_seized"), i18n.T("tui.remove_short_later_option")}, func(c int) {
			if c == 0 {
				answerReturned(st, r, 2)
			}
		}, nil)
		return
	}
	if err := st.Session.ReturnedDone(st.KsPath, r.DeviceID); err != nil {
		ShowCopyableError(err, st)
		return
	}
	for _, d := range st.KS.OwnDevices() {
		if bytes.Equal(d.Sibling, r.DeviceID) && d.State != keymodel.Revoked {
			startSeized(st, d)
			return
		}
	}
	st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.returned_no_identity_device"), name))
}
