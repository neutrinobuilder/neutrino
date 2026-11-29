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
		return i18n.T("devices.missing_three", need-n)
	}
	return i18n.T("devices.missing_more", s-1, need, need-n)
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

// SummaryLines are the case text, the devices of the identity with their
// state, this one first, and the line on the devices missing, as
// /sec-devices shows them; note, if set, adds to a device's line.
func SummaryLines(sum keystore.OwnSummary, others []keystore.OwnDevice, note func(keystore.OwnDevice) string) []string {
	out := CaseLines(sum.Valid, sum.Threshold)
	out = append(out, "", i18n.T("devices.identity_title"))
	out = append(out, "  "+i18n.T("devices.this_device")+"  "+StateName(sum.Mine))
	for _, d := range others {
		name := d.Label
		if name == "" {
			name = d.Fingerprint
		}
		line := "  " + name + "  " + StateName(d.State)
		if note != nil {
			if n := note(d); n != "" {
				line += "  " + n
			}
		}
		out = append(out, line)
	}
	if l := MissingLine(sum.Valid, sum.Threshold); l != "" {
		out = append(out, "", l)
	}
	return out
}
