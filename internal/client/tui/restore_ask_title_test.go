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

package tui

import (
	"fmt"
	"testing"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"

	tea "github.com/charmbracelet/bubbletea"
)

// TestRestoreStateTitle: the question on the device the backup came
// from says so, the others carry the name alone.
func TestRestoreStateTitle(t *testing.T) {
	if got, want := restoreStateTitle(keystore.OwnDevice{BackupOrigin: true}, "workstation"), fmt.Sprintf(i18n.T("tui.restore_ask_state_origin"), "workstation"); got != want {
		t.Fatalf("origin: %q, want %q", got, want)
	}
	if got, want := restoreStateTitle(keystore.OwnDevice{}, "tablet"), fmt.Sprintf(i18n.T("tui.root_sub_state_title"), "tablet"); got != want {
		t.Fatalf("other: %q, want %q", got, want)
	}
}

// TestRestoreAskDismissedRequestsRemoval: in the questions after a
// restore with no other device left, "no longer in use or broken" asks
// the removal of that device once the questions close, after this
// device is confirmed; "in use" asks none.
func TestRestoreAskDismissedRequestsRemoval(t *testing.T) {
	old, phone := keymodel.KeyID{2}, keymodel.KeyID{3}
	var removed []keymodel.KeyID
	confirmed := false
	m := &model{
		consoleIdx:  0,
		restoreStep: restoreDevice,
		restoreDevs: []keystore.OwnDevice{{ID: old, Label: "workstation"}, {ID: phone, Label: "phone"}},
		restoreAskDone: func(keepRoot bool) {
			confirmed = keepRoot
		},
		requestRemoval: func(id keymodel.KeyID, kind keymodel.RemovalKind, _ time.Time) error {
			if !confirmed {
				t.Fatal("removal asked before this device was confirmed")
			}
			if kind != keymodel.Dismissed {
				t.Fatalf("removal kind %v", kind)
			}
			removed = append(removed, id)
			return nil
		},
	}
	press := func(choice int) {
		t.Helper()
		k := answerKeys(m.restoreOptions())[choice]
		if handled, _ := m.updateRestoreAsk(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{k}}); !handled {
			t.Fatal("key not handled")
		}
	}
	press(1) // workstation: no longer in use or broken
	press(1) // phone: no longer in use or broken
	if len(removed) != 0 {
		t.Fatal("removal asked before the questions closed")
	}
	press(0) // no device missing
	if m.restoreStep != restoreIdle || len(removed) != 2 || removed[0] != old || removed[1] != phone {
		t.Fatalf("step %v, removed %v", m.restoreStep, removed)
	}
}
