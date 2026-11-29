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
	"fmt"
	"strings"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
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
}

// PendingCosigns returns what the other devices asked that this device
// has not confirmed: removals of a device of the open identity, remote
// nukes and detaches. push runs after a removal is confirmed, to send
// it to the contacts at once.
func (dc *Channel) PendingCosigns(push func()) []Cosign {
	var out []Cosign
	ks := dc.Session.Identity
	for _, ask := range ks.PendingRemovals() {
		ask := ask
		if len(ask.RequesterSibling) == 0 {
			continue
		}
		kind := i18n.T("tui.cosign_kind_dismissed")
		if ask.Kind == keymodel.Seized {
			kind = i18n.T("tui.cosign_kind_seized")
		}
		name := ownName(ask.Requester)
		out = append(out, Cosign{
			Text:          fmt.Sprintf(i18n.T("tui.cosign_removal"), name, ownName(ask.Target), kind),
			Requester:     ask.RequesterSibling,
			RequesterName: name,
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
				return fmt.Sprintf(i18n.T("tui.remove_progress"), ownName(ask.Target), n, s), nil
			},
		})
	}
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
// still among them, and the ordinary confirmation (/sec-device-confirm)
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

// SelfDestroyedLine is the notice on a sibling that destroyed itself.
func SelfDestroyedLine(u *keystore.UnlockedSlot, x keystore.SelfDestroyed) string {
	return fmt.Sprintf(i18n.T("tui.self_destroyed_text"), SiblingLabel(u, x.DeviceID), x.Ts.Local().Format("2006-01-02 15:04"), SelfReasonText(x.Reason))
}

// SelfReasonText names the trigger of a self-destruction.
func SelfReasonText(reason string) string {
	switch reason {
	case keystore.SelfReasonCommand, keystore.SelfReasonTime, keystore.SelfReasonUSB, keystore.SelfReasonRemote, keystore.SelfReasonDuress:
		return i18n.T("tui.self_destroyed_reason_" + reason)
	}
	return i18n.T("tui.self_destroyed_reason_unknown")
}
