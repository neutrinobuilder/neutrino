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
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// delIdentityModel is a model at /sec-del-local-identity's password
// prompt, with st as the identity's status and "pw" as its password.
func delIdentityModel(t *testing.T, st keystore.LocalIdentityStatus) (model, *bool) {
	t.Helper()
	deleted := false
	m := model{
		checkPassword:       func(c string) bool { return c == "pw" },
		localIdentityStatus: func() keystore.LocalIdentityStatus { return st },
		deleteIdentity:      &deleted,
	}
	m.handleInput("/sec-del-local-identity")
	if m.pwdMode != 15 {
		t.Fatalf("pwdMode %d after the command, want the identity password prompt", m.pwdMode)
	}
	return m, &deleted
}

func typeKeys(m model, keys ...tea.KeyMsg) (model, tea.Cmd) {
	var cmd tea.Cmd
	for _, k := range keys {
		var nm tea.Model
		nm, cmd = m.Update(k)
		m = nm.(model)
	}
	return m, cmd
}

var enter = keyOf(tea.KeyEnter)

// TestDelIdentityWrongPassword: a wrong identity password cancels, no
// confirmation is asked and nothing is deleted.
func TestDelIdentityWrongPassword(t *testing.T) {
	m, deleted := delIdentityModel(t, keystore.LocalIdentityStatus{})
	m, _ = typeKeys(m, runes("bad"), enter)
	if m.pwdMode != 0 || m.delIdentityStep != 0 || *deleted {
		t.Fatalf("pwdMode=%d step=%d deleted=%v after a wrong password", m.pwdMode, m.delIdentityStep, *deleted)
	}
}

// TestDelIdentityConfirm: with another identity in the file one
// confirmation deletes; "n" cancels; the only-device warning is shown.
func TestDelIdentityConfirm(t *testing.T) {
	m, deleted := delIdentityModel(t, keystore.LocalIdentityStatus{OnlyDevice: true})
	m, _ = typeKeys(m, runes("pw"), enter)
	if m.delIdentityStep != 1 {
		t.Fatalf("step %d after the password, want the confirmation", m.delIdentityStep)
	}
	m.ready = true
	if v := m.View(); !strings.Contains(v, "24") {
		t.Fatal("the only-device warning is missing")
	}
	no := string([]rune(i18n.T("common.no"))[0])
	m, _ = typeKeys(m, runes(no))
	if m.delIdentityStep != 0 || *deleted {
		t.Fatal("\"n\" did not cancel")
	}

	m, deleted = delIdentityModel(t, keystore.LocalIdentityStatus{})
	yes := string([]rune(i18n.T("common.yes"))[0])
	m, cmd := typeKeys(m, runes("pw"), enter, runes(yes))
	if !*deleted || cmd == nil || cmd() != tea.Quit() {
		t.Fatalf("deleted=%v: the confirmation must set DeleteIdentity and quit", *deleted)
	}
}

// TestDelIdentityLastAsksAgain: the file's last identity needs a further
// confirmation before deleting.
func TestDelIdentityLastAsksAgain(t *testing.T) {
	m, deleted := delIdentityModel(t, keystore.LocalIdentityStatus{Last: true})
	yes := string([]rune(i18n.T("common.yes"))[0])
	m, _ = typeKeys(m, runes("pw"), enter, runes(yes))
	if m.delIdentityStep != 2 || *deleted {
		t.Fatalf("step=%d deleted=%v after the first confirmation of the last identity", m.delIdentityStep, *deleted)
	}
	m, cmd := typeKeys(m, runes(yes))
	if !*deleted || cmd == nil || cmd() != tea.Quit() {
		t.Fatal("the further confirmation must set DeleteIdentity and quit")
	}
}
