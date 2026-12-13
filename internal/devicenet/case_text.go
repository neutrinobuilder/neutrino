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
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// CaseLines are the lines that tell what n valid devices of an identity,
// with threshold s, do against the loss and the theft of devices.
func CaseLines(n, s int) []string {
	if s < 2 {
		s = 2
	}
	if n <= 1 {
		return []string{i18n.T("devices.case_one_loss"), i18n.T("devices.case_theft_root")}
	}
	var out []string
	// Devices the others can still remove at once: the remaining ones
	// must be at least s.
	switch lose := n - s; {
	case lose <= 0 && n == 2:
		out = append(out, i18n.T("devices.case_loss_expiry_two"))
	case lose <= 0:
		out = append(out, i18n.T("devices.case_loss_expiry"))
	case lose == 1:
		out = append(out, i18n.T("devices.case_loss_one"))
	default:
		out = append(out, i18n.T("devices.case_loss_up_to", lose))
	}
	// Stolen devices with their passwords the others still remove:
	// fewer than s, and the others at least s.
	safe := min(s-1, n-s)
	switch {
	case safe <= 0:
		out = append(out, i18n.T("devices.case_theft_root"))
	case safe == 1:
		out = append(out, i18n.T("devices.case_theft_one"))
	default:
		out = append(out, i18n.T("devices.case_theft_up_to", safe))
	}
	if safe > 0 && s <= n {
		out = append(out, i18n.T("devices.case_theft_s", s))
	}
	return out
}

// MissingLine is the line on how many devices are missing for n valid
// devices with threshold s to resist as they should, empty when none is.
func MissingLine(n, s int) string {
	if s < 2 {
		s = 2
	}
	need := 2*s - 1
	if n >= need {
		return ""
	}
	if s == 2 {
		return i18n.T(MissingKey("devices.missing_three", need-n), need-n)
	}
	return i18n.T(MissingKey("devices.missing_more", need-n), s-1, need, need-n)
}

// MissingKey is the catalog key of a sentence ending with how many
// devices are missing: its "_one" form, in the singular, for one.
func MissingKey(key string, missing int) string {
	if missing == 1 {
		return key + "_one"
	}
	return key
}

// ownDeviceName is how a device of the identity is named: its label, its
// fingerprint without one.
func ownDeviceName(d keystore.OwnDevice) string {
	if d.Label != "" {
		return d.Label
	}
	return d.Fingerprint
}

// confirmStatus tells, for a device to confirm, who confirmed it out of
// how many confirmations it needs, and which valid devices have not
// confirmed it yet, by the names in names.
func confirmStatus(d keystore.OwnDevice, names map[keymodel.KeyID]string) string {
	list := func(ids []keymodel.KeyID) string {
		var s []string
		for _, id := range ids {
			if n, ok := names[id]; ok {
				s = append(s, n)
			} else {
				s = append(s, id.String()[:8])
			}
		}
		return strings.Join(s, ", ")
	}
	by := list(d.ConfirmedBy)
	if by == "" {
		by = i18n.T("devices.confirmed_by_none")
	}
	text := i18n.T("devices.confirmed_by", by, len(d.ConfirmedBy), d.ConfirmRequired)
	if len(d.ConfirmMissing) > 0 {
		text += "; " + i18n.T("devices.confirm_missing", list(d.ConfirmMissing))
	}
	return text
}

// StateName is how the state of a device of the identity is named.
func StateName(st keymodel.State) string {
	switch st {
	case keymodel.Valid:
		return i18n.T("devices.state_valid")
	case keymodel.ToConfirm:
		return i18n.T("devices.state_to_confirm")
	case keymodel.Contested:
		return i18n.T("devices.state_contested")
	case keymodel.Revoked:
		return i18n.T("devices.state_revoked")
	case keymodel.Expired:
		return i18n.T("devices.state_expired")
	}
	return ""
}

// AddDeviceLines are the section of /dev-list on how a new device
// enters the network: the title and steps, the platform's own steps text
// (devices.add_steps_tui or devices.add_steps_android) already filled.
func AddDeviceLines(steps string) []string {
	return append([]string{i18n.T("devices.add_title")}, strings.Split(steps, "\n")...)
}

// IdentityLines are the devices of the identity with their state, this
// one first, as /dev-list shows them; note, if set, adds to a device's
// line. With others nil, only this device.
func IdentityLines(sum keystore.OwnSummary, others []keystore.OwnDevice, note func(keystore.OwnDevice) string) []string {
	out := []string{i18n.T("devices.identity_title")}
	mine := thisDeviceName(sum)
	out = append(out, "  "+mine+"  "+StateName(sum.Mine))
	if sum.Fingerprint != "" {
		out = append(out, "    "+i18n.T("devices.own_fingerprint", sum.Fingerprint))
	}
	names := DeviceNames(sum, others)
	for _, d := range others {
		line := "  " + ownDeviceName(d) + "  " + DeviceDetail(d, names)
		if note != nil {
			if n := note(d); n != "" {
				line += "  " + n
			}
		}
		out = append(out, line)
		if d.Fingerprint != "" {
			out = append(out, "    "+i18n.T("devices.fingerprint", d.Fingerprint))
		}
	}
	return out
}

// thisDeviceName is how the lists name this device.
func thisDeviceName(sum keystore.OwnSummary) string {
	if sum.Label != "" {
		return i18n.T("devices.this_device_named", sum.Label)
	}
	return i18n.T("devices.this_device")
}

// DeviceNames names each device of the identity, this one included, for
// DeviceDetail.
func DeviceNames(sum keystore.OwnSummary, others []keystore.OwnDevice) map[keymodel.KeyID]string {
	names := map[keymodel.KeyID]string{sum.ID: thisDeviceName(sum)}
	for _, d := range others {
		names[d.ID] = ownDeviceName(d)
	}
	return names
}

// DeviceDetail is what follows a device's name in the lists: its state,
// who confirmed it when it is to confirm, and DeviceStatus.
func DeviceDetail(d keystore.OwnDevice, names map[keymodel.KeyID]string) string {
	line := StateName(d.State)
	if d.State == keymodel.ToConfirm {
		line += "  " + confirmStatus(d, names)
	}
	if s := DeviceStatus(d); s != "" {
		line += " · " + s
	}
	return line
}

// CaseHelpLines are what the identity's devices do against loss and
// theft, and the line on the devices missing, as /dev-list shows them
// after the devices.
func CaseHelpLines(sum keystore.OwnSummary) []string {
	out := CaseLines(sum.Valid, sum.Threshold)
	if l := MissingLine(sum.Valid, sum.Threshold); l != "" {
		out = append(out, "", l)
	}
	return out
}

// ConfirmGuideLines tell how to confirm a device of the identity: this
// one, when it is still to confirm in the identity or waits for its
// network (awaiting; with siblings, also from a valid one with confirm),
// or the others to confirm. sync and confirm name the indoor sync and
// the confirmation of a device as the interface shows them. Empty when
// no device is to confirm.
func ConfirmGuideLines(sum keystore.OwnSummary, others []keystore.OwnDevice, hasSiblings bool, sync, confirm string) []string {
	if sum.Mine == keymodel.ToConfirm {
		return []string{SelfToConfirmLine(hasSiblings, sync, confirm)}
	}
	for _, d := range others {
		if d.State == keymodel.ToConfirm {
			return []string{i18n.T("devices.peer_to_confirm_steps", sync, confirm)}
		}
	}
	return nil
}

// SelfToConfirmLine tells how this device, still to confirm, gets
// confirmed: with an indoor sync next to a valid device and, when it
// has siblings, also with confirm on a valid one.
func SelfToConfirmLine(hasSiblings bool, sync, confirm string) string {
	if hasSiblings {
		return i18n.T("devices.self_to_confirm_both", sync, confirm)
	}
	return i18n.T("devices.self_to_confirm_lan", sync)
}

// EnvelopesWarning is the warning shown before confirming a sibling
// when, should it host the open identity of ks, the identity's update
// recipients would exceed envelopes; empty otherwise.
func EnvelopesWarning(ks *keystore.Keystore, envelopes int) string {
	n := len(ks.UpdateRecipients()) + 1
	if n <= envelopes {
		return ""
	}
	return fmt.Sprintf(i18n.T("devices.envelopes_confirm_warning"), n, envelopes)
}

// EnvelopesShortLine is the Console line when the open identity has
// recipients update recipients, more than envelopes.
func EnvelopesShortLine(recipients, envelopes int) string {
	return fmt.Sprintf(i18n.T("devices.envelopes_short"), recipients, envelopes)
}

// DeviceStatus is what the lists of the identity's devices add to a
// device's name and state: "no longer in use or broken" when a removal
// request says so, its latest sign of life, and, for a device no longer
// in use, the date it goes away by itself (its expiry).
func DeviceStatus(d keystore.OwnDevice) string {
	var parts []string
	if d.Dismissed {
		parts = append(parts, i18n.T("tui.cosign_kind_dismissed"))
	}
	if !d.LastSign.IsZero() {
		parts = append(parts, fmt.Sprintf(i18n.T("tui.sibling_last_seen"), d.LastSign.Local().Format("2006-01-02 15:04")))
	}
	if d.Dismissed && !d.Expiry.IsZero() {
		parts = append(parts, fmt.Sprintf(i18n.T("devices.expires_on"), d.Expiry.Local().Format("2006-01-02 15:04")))
	}
	return strings.Join(parts, " · ")
}

// RaiseLastSign raises each device's latest sign of life to the
// heartbeat of the sibling it is (heartbeat, by sibling DeviceID), when
// later.
func RaiseLastSign(devs []keystore.OwnDevice, heartbeat func(deviceID []byte) time.Time) {
	for i := range devs {
		if len(devs[i].Sibling) == 0 {
			continue
		}
		if t := heartbeat(devs[i].Sibling); t.After(devs[i].LastSign) {
			devs[i].LastSign = t
		}
	}
}
