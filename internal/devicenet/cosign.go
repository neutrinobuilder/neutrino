// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package devicenet

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// Cosign is something another device of the user asked that this device
// can confirm, only once the user typed the code shown on the device
// that asked (RequestRequesterCode, keystore.UnlockedSlot.CheckRequesterCode).
type Cosign struct {
	// Text says what was asked, by whom and about which device.
	Text string
	// Requester is the sibling DeviceID of the device that asked, and
	// RequesterName its name.
	Requester     []byte
	RequesterName string
	// NetPassword reports that confirming needs this device's network
	// password.
	NetPassword bool
	// Confirm confirms it and returns the line that reports the outcome.
	Confirm func(password string) (string, error)
	// Prompt, when set, is the code prompt shown in place of the one for
	// a request made by another device.
	Prompt string
	// Check, when set, checks the typed code in place of the challenge
	// sent to Requester (a code that needs no request).
	Check func(code string) error
}

// Ways the answer "no longer in use or broken" about a device of the
// open identity proceeds (DismissCheck).
const (
	// DismissDirect: not a sibling, or silent for longer than
	// sibling_detach_after: a broken device cannot show a code, none is
	// asked.
	DismissDirect = iota
	// DismissCode: the device answers now: its code is asked.
	DismissCode
	// DismissAsk: heard from within sibling_detach_after but silent now:
	// only the user knows whether it is broken or switched off, so the
	// user types its code or states that it is broken.
	DismissAsk
)

// DismissCheck tells how the answer "no longer in use or broken" about
// sibling proceeds, with the time it was last heard from.
func (dc *Channel) DismissCheck(sibling []byte) (kind int, lastSeen time.Time) {
	if len(sibling) == 0 {
		return DismissDirect, time.Time{}
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return DismissDirect, time.Time{}
	}
	for _, s := range d.Siblings {
		if !bytes.Equal(s.DeviceID, sibling) {
			continue
		}
		dc.answeredMu.Lock()
		answers := dc.answered[shared.KeyOf(sibling)]
		dc.answeredMu.Unlock()
		if answers {
			return DismissCode, s.LastSeen
		}
		window := 720 * time.Hour
		if dc.DetachAfter != nil {
			window = dc.DetachAfter()
		}
		if !s.LastSeen.IsZero() && time.Since(s.LastSeen) <= window {
			return DismissAsk, s.LastSeen
		}
		return DismissDirect, s.LastSeen
	}
	return DismissDirect, time.Time{}
}

// DismissAskLine is the question when the device to remove as no
// longer in use or broken was heard from at lastSeen but is silent now.
func DismissAskLine(target keystore.OwnDevice, lastSeen time.Time) string {
	return fmt.Sprintf(i18n.T("devices.dismiss_ask"), ownName(target), lastSeen.Local().Format("2006-01-02 15:04"))
}

// CodeCosign asks the code shown on target itself and confirms nothing:
// the caller asks the removal once the code matched. ok is false when
// target is not a sibling.
func CodeCosign(target keystore.OwnDevice) (Cosign, bool) {
	if len(target.Sibling) == 0 {
		return Cosign{}, false
	}
	name := ownName(target)
	return Cosign{
		Text:          fmt.Sprintf(i18n.T("devices.dismiss_text"), name),
		Requester:     target.Sibling,
		RequesterName: name,
		Prompt:        fmt.Sprintf(i18n.T("devices.dismiss_code_prompt"), name),
		Confirm:       func(string) (string, error) { return "", nil },
	}, true
}

// RemovalQuestion is the question on a device of the open identity that
// another device asked to remove: confirm the removal with the code of
// the device that asked, or state that the target is in use with the
// code of the target itself.
type RemovalQuestion struct {
	// Key identifies the question for "later".
	Key string
	// Text says which device asked to remove which, and as what;
	// TargetName names the device to remove.
	Text       string
	TargetName string
	// Confirm signs this device's request too; Keep makes this device
	// send the target the identity's updates again (KeepDevice). KeepOK
	// is false when the target is not a sibling, so its code cannot be
	// asked.
	Confirm Cosign
	Keep    Cosign
	KeepOK  bool
}

// RemovalQuestions returns one question for each device of the open
// identity that other devices asked to remove, this device did not ask
// itself and did not already keep. push runs after a confirmation, to
// send it to the contacts at once.
func (dc *Channel) RemovalQuestions(push func()) []RemovalQuestion {
	ks := dc.Session.Identity
	var out []RemovalQuestion
	seen := map[keymodel.KeyID]bool{}
	for _, ask := range ks.PendingRemovals() {
		ask := ask
		if len(ask.RequesterSibling) == 0 || seen[ask.Target.ID] {
			continue
		}
		seen[ask.Target.ID] = true
		kind := i18n.T("tui.cosign_kind_dismissed")
		if ask.Kind == keymodel.Seized {
			kind = i18n.T("tui.cosign_kind_seized")
		}
		name, target := ownName(ask.Requester), ownName(ask.Target)
		text := fmt.Sprintf(i18n.T("devices.removal_question"), name, target, kind)
		q := RemovalQuestion{Key: "removal:" + ask.Target.ID.String(), Text: text, TargetName: target}
		q.Confirm = Cosign{
			Text:          text,
			Requester:     ask.RequesterSibling,
			RequesterName: name,
			Prompt:        fmt.Sprintf(i18n.T("devices.dismiss_code_prompt"), name),
			Confirm: func(string) (string, error) {
				if err := ks.CosignRemoval(ask); err != nil {
					return "", err
				}
				if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
					return "", err
				}
				if push != nil {
					push()
				}
				dc.Saved()
				n, s := 0, 0
				for _, d := range ks.OwnDevices() {
					if d.ID == ask.Target.ID {
						n, s = d.Removal, d.Threshold
					}
				}
				return fmt.Sprintf(i18n.T("tui.remove_progress"), target, n, s), nil
			},
		}
		q.Keep, q.KeepOK = dc.KeepCosign(ask.Target)
		out = append(out, q)
	}
	return out
}

// KeepCosign is the answer "in use" about target, confirmed with the
// code shown on target itself: when this device asked to remove target
// it withdraws its request, otherwise it sends target the identity's
// updates again, on this device only (KeepDevice). ok is false when
// target is not a sibling.
func (dc *Channel) KeepCosign(target keystore.OwnDevice) (Cosign, bool) {
	if len(target.Sibling) == 0 {
		return Cosign{}, false
	}
	ks := dc.Session.Identity
	name := ownName(target)
	return Cosign{
		Text:          fmt.Sprintf(i18n.T("devices.keep_text"), name),
		Requester:     target.Sibling,
		RequesterName: name,
		Prompt:        fmt.Sprintf(i18n.T("devices.dismiss_code_prompt"), name),
		Confirm: func(string) (string, error) {
			withdraw := ks.HasOwnRemoval(target.ID)
			var err error
			if withdraw {
				err = ks.WithdrawRemoval(target.ID)
			} else {
				err = ks.KeepDevice(target.ID)
			}
			if err != nil {
				return "", err
			}
			if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
				return "", err
			}
			if withdraw && dc.OnOwnGraphChanged != nil {
				dc.OnOwnGraphChanged()
			}
			dc.Saved()
			return fmt.Sprintf(i18n.T("devices.keep_done"), name), nil
		},
	}, true
}

// PendingCosigns returns what the other devices asked that this device
// has not confirmed, other than removals (RemovalQuestions): remote
// nukes, detaches, reconfirmations and thresholds. push runs after a removal is confirmed, to send
// it to the contacts at once.
func (dc *Channel) PendingCosigns(push func()) []Cosign {
	var out []Cosign
	ks := dc.Session.Identity
	for _, ask := range ks.ReconfirmAsks() {
		if c, ok := dc.ReconfirmCosign(ask, push); ok {
			out = append(out, c)
		}
	}
	if t, requester, ok := ks.ThresholdToConfirm(); ok && len(requester.Sibling) > 0 {
		name := ownName(requester)
		out = append(out, Cosign{
			Text:          fmt.Sprintf(i18n.T("tui.cosign_threshold"), name, t.NewThreshold),
			Requester:     requester.Sibling,
			RequesterName: name,
			Confirm: func(string) (string, error) {
				if err := ks.CosignThreshold(); err != nil {
					return "", err
				}
				if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
					return "", err
				}
				if push != nil {
					push()
				}
				dc.Saved()
				return i18n.T("tui.threshold_cosigned"), nil
			},
		})
	}
	if sub, ok := ks.RootSubstitutionToConfirm(); ok && len(sub.Endorsements) > 0 {
		var requester keystore.OwnDevice
		for _, d := range ks.OwnDevices() {
			if d.ID == sub.Endorsements[0].Signer {
				requester = d
			}
		}
		if len(requester.Sibling) > 0 {
			name := ownName(requester)
			out = append(out, Cosign{
				Text:          fmt.Sprintf(i18n.T("tui.cosign_root_sub"), name),
				Requester:     requester.Sibling,
				RequesterName: name,
				Confirm: func(string) (string, error) {
					if err := ks.CosignRootSubstitution(); err != nil {
						return "", err
					}
					if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
						return "", err
					}
					if push != nil {
						push()
					}
					dc.Saved()
					return i18n.T("tui.root_sub_cosigned"), nil
				},
			})
		}
	}
	for _, o := range dc.Session.PendingNetOrders() {
		o := o
		name, target := SiblingLabel(dc.Session, o.RequesterID), SiblingLabel(dc.Session, o.TargetID)
		key := "tui.cosign_detach"
		if o.Kind == keystore.NetActionRemoteNuke {
			key = "tui.cosign_nuke"
		}
		text := fmt.Sprintf(i18n.T(key), name, target)
		out = append(out, Cosign{
			Text:          text,
			Requester:     o.RequesterID,
			RequesterName: name,
			NetPassword:   true,
			Confirm: func(password string) (string, error) {
				complete, err := dc.CosignNetOrder(o.Kind, o.RequesterID, o.TargetID, password)
				if err != nil {
					return "", err
				}
				if complete {
					return fmt.Sprintf(i18n.T("tui.order_done"), text), nil
				}
				n, th := dc.Session.NetOrderSigners(o.Kind, o.RequesterID, o.TargetID)
				return fmt.Sprintf(i18n.T("tui.order_progress"), text, n, th), nil
			},
		})
	}
	return out
}

// ownName is how a device of the own graph is named: its label, or its
// fingerprint when this device knows no label for it.
func ownName(d keystore.OwnDevice) string {
	if d.Label != "" {
		return d.Label
	}
	return d.Fingerprint
}

// ForwardedLine is the Console line for an item of the own identity a
// contact forwarded.
func ForwardedLine(f keystore.Forwarded) string {
	if f.Kind == keystore.ForwardedDevice {
		return i18n.T("tui.forwarded_device", ownName(f.Device))
	}
	return i18n.T("tui.forwarded_removal", ownName(f.Requester), ownName(f.Device))
}

// ContactToConfirmLine is the Console line for a new device of contact
// name that no other device of the contact introduced.
func ContactToConfirmLine(name string) string {
	return i18n.T("tui.contact_device_to_confirm", name, name)
}

// ReconfirmLine is the question on a device that entered after the
// declared time of a seizure, brought in by the seized device.
func ReconfirmLine(ask keystore.ReconfirmAsk) string {
	entered := ask.Device.Entered
	if entered.IsZero() {
		entered = ask.Since
	}
	return fmt.Sprintf(i18n.T("tui.reconfirm_text"), ownName(ask.Device), entered.Local().Format("2006-01-02"), entered.Local().Format("15:04"), ownName(ask.By), ask.Device.Fingerprint)
}

// ReconfirmCosign is the confirmation of ask with the code shown on the
// device to confirm again; ok is false when this device does not know it
// as a sibling, so it cannot ask its code.
func (dc *Channel) ReconfirmCosign(ask keystore.ReconfirmAsk, push func()) (Cosign, bool) {
	if len(ask.Device.Sibling) == 0 {
		return Cosign{}, false
	}
	ks := dc.Session.Identity
	name := ownName(ask.Device)
	return Cosign{
		Text:          ReconfirmLine(ask),
		Requester:     ask.Device.Sibling,
		RequesterName: name,
		Confirm: func(string) (string, error) {
			if err := ks.ReconfirmDevice(ask.Device.ID); err != nil {
				return "", err
			}
			if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
				return "", err
			}
			if push != nil {
				push()
			}
			dc.Saved()
			return fmt.Sprintf(i18n.T("tui.reconfirm_done"), name), nil
		},
	}, true
}

// names joins the names of devices.
func names(ds []keystore.OwnDevice) string {
	var out []string
	for _, d := range ds {
		out = append(out, ownName(d))
	}
	return strings.Join(out, ", ")
}

// SelfRemovalLine is what this device shows when other devices asked to
// remove it.
func SelfRemovalLine(ask keystore.SelfRemovalAsk) string {
	kind := i18n.T("tui.cosign_kind_dismissed")
	if ask.Kind == keymodel.Seized {
		kind = i18n.T("tui.cosign_kind_seized")
	}
	return fmt.Sprintf(i18n.T("tui.self_removal_text"), names(ask.Requesters), kind)
}

// RefusalLine is the alert on a device that refused its removal.
func RefusalLine(a keystore.RefusalAlert) string {
	b := ownName(a.Device)
	return fmt.Sprintf(i18n.T("tui.refusal_text"), b, names(a.Requesters), b, b)
}

// RefusalCosign is the answer "it is with me" to a refusal, with the
// code shown on the device that refused; ok is false when this device
// does not know it as a sibling, so it cannot ask its code.
func (dc *Channel) RefusalCosign(a keystore.RefusalAlert, push func()) (Cosign, bool) {
	if len(a.Device.Sibling) == 0 {
		return Cosign{}, false
	}
	ks := dc.Session.Identity
	name := ownName(a.Device)
	return Cosign{
		Text:          RefusalLine(a),
		Requester:     a.Device.Sibling,
		RequesterName: name,
		Confirm: func(string) (string, error) {
			if err := ks.AnswerRefusal(a, true); err != nil {
				return "", err
			}
			if err := dc.Session.SaveSlot(dc.KsPath); err != nil {
				return "", err
			}
			if push != nil {
				push()
			}
			dc.Saved()
			return fmt.Sprintf(i18n.T("tui.refusal_done"), names(a.Requesters)), nil
		},
	}, true
}

// JoinLine is the question on a device to confirm born from the backup
// of a device no longer among the user's; ok is false when its issuer is
// still among them, and the ordinary confirmation (/dev-confirm)
// applies.
func JoinLine(ks *keystore.Keystore, a keystore.JoinAsk) (string, bool) {
	st, marked := ks.RemovedStateOf(a.Issuer)
	if !a.IssuerGone && !(marked && st.Revoked) {
		return "", false
	}
	issuer := a.IssuerLabel
	if issuer == "" {
		issuer = fmt.Sprintf("%x", a.Issuer)
	}
	date := i18n.T("tui.join_backup_never")
	if !a.Announced.IsZero() {
		date = a.Announced.Local().Format("2006-01-02 15:04")
	}
	var backup string
	switch {
	case marked && st.Kind == keymodel.Dismissed:
		backup = fmt.Sprintf(i18n.T("tui.join_backup_dismissed"), date, issuer)
	case marked && !st.Since.IsZero() && !a.Announced.IsZero() && a.Announced.Before(st.Since):
		backup = fmt.Sprintf(i18n.T("tui.join_backup_before"), date, issuer)
	default:
		backup = fmt.Sprintf(i18n.T("tui.join_backup_after"), date, issuer)
	}
	arrived := "?"
	if !a.Arrived.IsZero() {
		arrived = a.Arrived.Local().Format("2006-01-02 15:04")
	}
	return fmt.Sprintf(i18n.T("tui.join_text"), issuer, backup, arrived, a.Fingerprint), true
}

// ReturnedLine is the question on a sibling back after a silence.
func ReturnedLine(u *keystore.UnlockedSlot, r keystore.Returned) string {
	days := int(r.At.Sub(r.Since).Hours() / 24)
	return fmt.Sprintf(i18n.T("tui.returned_text"), SiblingLabel(u, r.DeviceID), days)
}

// ReturnedCosign is the answer "in use" about a sibling back after a
// silence, with the code shown on it.
func (dc *Channel) ReturnedCosign(r keystore.Returned) Cosign {
	name := SiblingLabel(dc.Session, r.DeviceID)
	return Cosign{
		Text:          ReturnedLine(dc.Session, r),
		Requester:     r.DeviceID,
		RequesterName: name,
		Confirm: func(string) (string, error) {
			if err := dc.Session.ReturnedDone(dc.KsPath, r.DeviceID); err != nil {
				return "", err
			}
			return fmt.Sprintf(i18n.T("tui.returned_in_use_done"), name), nil
		},
	}
}

// SelfDestroyedLine is the notice on a sibling that destroyed itself,
// as it stands at the contacts of the open identity: removed, contested
// until its expiry, or not a device of this identity.
func SelfDestroyedLine(u *keystore.UnlockedSlot, x keystore.SelfDestroyed) string {
	name, when, reason := SiblingLabel(u, x.DeviceID), x.Ts.Local().Format("2006-01-02 15:04"), SelfReasonText(x.Reason)
	for _, d := range u.Identity.OwnDevices() {
		if !bytes.Equal(d.Sibling, x.DeviceID) {
			continue
		}
		if d.State == keymodel.Revoked {
			return fmt.Sprintf(i18n.T("tui.self_destroyed_text"), name, when, reason)
		}
		expiry := "?"
		if e := u.Identity.RemovalOutlookFor(d.ID).Expiry; !e.IsZero() {
			expiry = e.Local().Format("2006-01-02")
		}
		return fmt.Sprintf(i18n.T("tui.self_destroyed_text_contested"), name, when, reason, expiry)
	}
	return fmt.Sprintf(i18n.T("tui.self_destroyed_text_other"), name, when, reason)
}

// SelfReasonText names the trigger of a self-destruction.
func SelfReasonText(reason string) string {
	switch reason {
	case keystore.SelfReasonCommand, keystore.SelfReasonTime, keystore.SelfReasonUSB, keystore.SelfReasonRemote, keystore.SelfReasonDuress, keystore.SelfReasonDeleted:
		return i18n.T("tui.self_destroyed_reason_" + reason)
	}
	return i18n.T("tui.self_destroyed_reason_unknown")
}
