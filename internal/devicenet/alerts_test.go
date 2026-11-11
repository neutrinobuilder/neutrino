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
	"strings"
	"testing"
	"time"
)

// TestPendingAndPopupAlerts: alerts marked done here are never pending,
// and only pending alerts with a known origin reach the popup.
func TestPendingAndPopupAlerts(t *testing.T) {
	all := []AlertInfo{
		{Label: "a", Origin: "self", SelfDone: true},
		{Label: "b", Origin: "remote_nuke"},
		{Label: "c"},
	}
	if p := PendingAlerts(all); len(p) != 2 || p[0].Label != "b" || p[1].Label != "c" {
		t.Fatalf("PendingAlerts = %+v", p)
	}
	if p := PopupAlerts(all); len(p) != 1 || p[0].Label != "b" {
		t.Fatalf("PopupAlerts = %+v", p)
	}
}

// TestAlertPopupTextNamesEveryTarget: the popup text explains every
// alert it is given.
func TestAlertPopupTextNamesEveryTarget(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 0, 0, time.Local)
	text := AlertPopupText([]AlertInfo{
		{Label: "laptop", Origin: "self", Ts: ts},
		{Label: "phone", Origin: "remote_nuke", Issuer: "desk", Ts: ts},
	})
	for _, want := range []string{"laptop", "phone", "desk", "2026-01-02 03:04"} {
		if !strings.Contains(text, want) {
			t.Errorf("popup text lacks %q", want)
		}
	}
}
