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

package i18n

import (
	"strings"
	"testing"
)

// TestAddStepsConfirmBothWays checks, in every language, that step 3 of
// the add-device guide names both ways of confirming the new device (the
// confirm command over the same network, Tor or I2P, and the indoor
// sync on the local network) and that the Android text formats without
// missing or extra arguments.
func TestAddStepsConfirmBothWays(t *testing.T) {
	orig := active
	t.Cleanup(func() { SetActive(orig) })
	for _, l := range []Lang{LangIT, LangEN, LangFR, LangDE, LangES, LangRO, LangRU} {
		SetActive(l)
		tui := T("devices.add_steps_tui", "A", "B", "C")
		android := T("devices.add_steps_android", "BACKUP", "RESTORE", "YES", "QUESTION", "CONFIRM", "INDOOR")
		for name, s := range map[string]string{"tui": tui, "android": android} {
			if strings.Contains(s, "%!") {
				t.Errorf("%s %s: bad format: %q", l, name, s)
			}
			step3 := ""
			for _, line := range strings.Split(s, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "3.") {
					step3 = line
				}
			}
			if !strings.Contains(step3, "Tor") || !strings.Contains(step3, "I2P") {
				t.Errorf("%s %s: step 3 does not name Tor and I2P: %q", l, name, step3)
			}
			confirm, indoor := "/dev-confirm", "/net-indoor-sync"
			if name == "android" {
				confirm, indoor = "CONFIRM", "INDOOR"
			}
			if !strings.Contains(step3, confirm) || !strings.Contains(step3, indoor) {
				t.Errorf("%s %s: step 3 lacks %s or %s: %q", l, name, confirm, indoor, step3)
			}
		}
		if strings.Count(android, "INDOOR") != 2 {
			t.Errorf("%s android: indoor sync named %d times, want 2", l, strings.Count(android, "INDOOR"))
		}
	}
}
