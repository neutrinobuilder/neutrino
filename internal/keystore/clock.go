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

package keystore

import (
	"encoding/hex"
	"fmt"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

// noteClockRefusedLocked records that the renewal of contact pub was
// refused for the time, off by diff seconds; with two different contacts
// refused this device's own clock is likely wrong, and OnClockSuspect
// runs once.
func (ks *Keystore) noteClockRefusedLocked(pub []byte, diff int64) {
	if ks.clockRefused == nil {
		ks.clockRefused = map[string]int64{}
	}
	ks.clockRefused[hex.EncodeToString(pub)] = diff
	if len(ks.clockRefused) < 2 || ks.clockShown["suspect"] || ks.OnClockSuspect == nil {
		return
	}
	if ks.clockShown == nil {
		ks.clockShown = map[string]bool{}
	}
	ks.clockShown["suspect"] = true
	cb := ks.OnClockSuspect
	go cb(-diff / 60)
}

// ClockSuspectLine is the warning on a device that refused for the time
// the renewals of several contacts.
func ClockSuspectLine(minutes int64) string {
	return fmt.Sprintf(i18n.T("keystore.clock_suspect"), abs64(minutes))
}

// NoteClock compares the clock that contact pub reported in a probe_ack
// with this device's: past the window a renewal is accepted in, it
// returns the warning to show, once per situation. Reported by two or
// more contacts, this device's clock is wrong; by one only, the warning
// names that contact, whose clock may be the wrong one.
func (ks *Keystore) NoteClock(pub []byte, theirs int64) (string, bool) {
	if theirs == 0 {
		return "", false
	}
	diff := theirs - time.Now().UTC().Unix()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	key := hex.EncodeToString(pub)
	if ks.clockReports == nil {
		ks.clockReports = map[string]int64{}
	}
	if diff <= keymodel.ClockWindow && diff >= -keymodel.ClockWindow {
		delete(ks.clockReports, key)
		return "", false
	}
	ks.clockReports[key] = diff
	if ks.clockShown == nil {
		ks.clockShown = map[string]bool{}
	}
	if len(ks.clockReports) >= 2 {
		if ks.clockShown["own"] {
			return "", false
		}
		ks.clockShown["own"] = true
		return fmt.Sprintf(i18n.T("keystore.clock_own"), abs64(diff/60)), true
	}
	if ks.clockShown["one:"+key] {
		return "", false
	}
	ks.clockShown["one:"+key] = true
	name := key
	for _, c := range ks.Contacts {
		if hex.EncodeToString(c.IdentityPub) == key {
			name = c.DisplayName()
		}
	}
	return fmt.Sprintf(i18n.T("keystore.clock_one"), name, abs64(diff/60)), true
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
