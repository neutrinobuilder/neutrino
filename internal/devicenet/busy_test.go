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

import "testing"

// TestClaimOneRoundPerSibling: a second round toward the same sibling is
// refused while the first runs, another sibling is not affected, and the
// sibling is free again once the first round ends.
func TestClaimOneRoundPerSibling(t *testing.T) {
	var dc Channel
	if !dc.claim("hb:a") {
		t.Fatal("first round refused")
	}
	if dc.claim("hb:a") {
		t.Fatal("second round toward the same sibling accepted while the first runs")
	}
	if !dc.claim("hb:b") || !dc.claim("in:a") {
		t.Fatal("a round toward another sibling, or of another kind, refused")
	}
	dc.release("hb:a")
	if !dc.claim("hb:a") {
		t.Fatal("round refused after the previous one ended")
	}
}
