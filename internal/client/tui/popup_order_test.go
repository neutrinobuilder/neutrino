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
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// A key on a text popup shown above a device question closes the popup
// and leaves the question untouched, to be answered next.
func TestTextPopupKeyBeforeQuestion(t *testing.T) {
	m := wakeTestModel(time.Now())
	m.textPopupMode = true
	m.textPopupContent = "alert"
	m.choice = &choiceAsk{key: "q", text: "question", options: []string{"a", "b"}, noLater: true}
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	got := nm.(model)
	if got.textPopupMode {
		t.Fatal("the key did not close the text popup")
	}
	if got.choice == nil || got.choice.idx != 0 {
		t.Fatalf("the key reached the question underneath: %+v", got.choice)
	}
}
