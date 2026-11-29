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

	"neutrino/internal/i18n"
)

// TestCaseLines: the case text for 1 to 5 devices, and the line on the
// devices missing.
func TestCaseLines(t *testing.T) {
	i18n.SetActive(i18n.ParseLang("en"))
	cases := []struct {
		n, s int
		want []string
	}{
		{1, 2, []string{"recover the identity with the 24 words", "speak as you until you replace"}},
		{2, 2, []string{"the other alone is not enough", "speak as you until you replace"}},
		{3, 2, []string{"of one: the others remove it at once", "Theft of one device", "Theft of 2 devices"}},
		{4, 2, []string{"of up to 2: the others", "Theft of one device", "Theft of 2 devices"}},
		{5, 3, []string{"of up to 2: the others", "Theft of up to 2 devices", "Theft of 3 devices"}},
		{3, 3, []string{"the others alone are not enough", "speak as you until you replace"}},
	}
	for _, c := range cases {
		got := CaseLines(c.n, c.s)
		if len(got) != len(c.want) {
			t.Fatalf("%d devices, S=%d: %q", c.n, c.s, got)
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%d devices, S=%d, line %d: %q lacks %q", c.n, c.s, i, got[i], w)
			}
		}
	}
	if l := MissingLine(2, 2); !strings.Contains(l, "at least 3 devices are needed: 1 missing") {
		t.Errorf("2 devices: %q", l)
	}
	if l := MissingLine(3, 3); !strings.Contains(l, "theft of 2 devices") || !strings.Contains(l, "at least 5 devices are needed: 2 missing") {
		t.Errorf("3 devices, S=3: %q", l)
	}
	if l := MissingLine(5, 3); l != "" {
		t.Errorf("5 devices: %q", l)
	}
}
