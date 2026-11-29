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
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// AlertInfo is one open alert, as offered for marking done and shown in
// the alert popup: the target, the origin of the alert (Origin, one of
// keystore's AlertOrigin*, empty if only states were received), the
// device that issued it and when, how many of the expected devices are
// at state 1 and whether this device already is.
type AlertInfo struct {
	TargetID []byte
	Label    string
	Origin   string
	Issuer   string
	Ts       time.Time
	Done     int
	Total    int
	SelfDone bool
	// Reason is, for a self-alert, the trigger that destroyed the
	// target (keystore.SelfReason*).
	Reason string
}

// alertInfo describes alert a of devices section d: target, origin and
// issuer of its primary notice, progress of the states.
func alertInfo(u *keystore.UnlockedSlot, d keystore.DeviceSection, a keystore.Alert) AlertInfo {
	done, total := d.AlertProgress(a)
	info := AlertInfo{TargetID: a.TargetID, Label: SiblingLabel(u, a.TargetID), Done: done, Total: total, SelfDone: a.IsDone(d.DeviceID)}
	if n, ok := a.Primary(); ok {
		info.Origin, info.Ts, info.Reason = n.Origin, n.Ts, n.Reason
		info.Issuer = SiblingLabel(u, n.IssuerID)
		if bytes.Equal(n.IssuerID, d.DeviceID) {
			info.Issuer = d.DeviceLabel
		}
	}
	return info
}

// OpenAlerts describes every open alert of u's devices section, nil
// without one.
func OpenAlerts(u *keystore.UnlockedSlot) []AlertInfo {
	d, ok := u.Devices()
	if !ok {
		return nil
	}
	out := make([]AlertInfo, 0, len(d.Alerts))
	for _, a := range d.Alerts {
		out = append(out, alertInfo(u, d, a))
	}
	return out
}

// AlertInfoFor describes the open alert for targetID.
func AlertInfoFor(u *keystore.UnlockedSlot, targetID []byte) (AlertInfo, bool) {
	d, ok := u.Devices()
	if !ok {
		return AlertInfo{}, false
	}
	for _, a := range d.Alerts {
		if bytes.Equal(a.TargetID, targetID) {
			return alertInfo(u, d, a), true
		}
	}
	return AlertInfo{}, false
}

// PendingAlerts returns the alerts of all this device has not marked
// done yet.
func PendingAlerts(all []AlertInfo) []AlertInfo {
	var out []AlertInfo
	for _, a := range all {
		if !a.SelfDone {
			out = append(out, a)
		}
	}
	return out
}

// PopupAlerts returns the pending alerts of all whose origin this
// device knows: the ones the alert popup explains.
func PopupAlerts(all []AlertInfo) []AlertInfo {
	var out []AlertInfo
	for _, a := range PendingAlerts(all) {
		if a.Origin != "" {
			out = append(out, a)
		}
	}
	return out
}

// AlertWhatLine says what happened for alert a: target, origin, issuer
// and time.
func AlertWhatLine(a AlertInfo) string {
	ts := a.Ts.Local().Format("2006-01-02 15:04")
	switch a.Origin {
	case "remote_nuke":
		return fmt.Sprintf(i18n.T("tui.alert_what_remote_nuke"), ts, a.Issuer, a.Label)
	case "self":
		return fmt.Sprintf(i18n.T("tui.alert_what_self"), ts, a.Label, SelfReasonText(a.Reason))
	default:
		return fmt.Sprintf(i18n.T("tui.alert_what_duress"), ts, a.Label, a.Issuer)
	}
}

// AlertPopupText is the body of the alert popup for alerts: for each,
// what happened, what Neutrino did, what the user has to do and why.
func AlertPopupText(alerts []AlertInfo) string {
	var b bytes.Buffer
	for i, a := range alerts {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(AlertWhatLine(a))
		b.WriteString("\n\n")
		b.WriteString(fmt.Sprintf(i18n.T("tui.alert_popup_done"), a.Label))
		b.WriteString("\n")
		b.WriteString(fmt.Sprintf(i18n.T("tui.alert_popup_todo"), a.Label))
		b.WriteString("\n")
		b.WriteString(fmt.Sprintf(i18n.T("tui.alert_popup_why"), a.Label))
	}
	return b.String()
}
