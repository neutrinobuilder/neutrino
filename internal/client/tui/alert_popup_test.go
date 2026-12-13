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
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"neutrino/internal/keystore"
)

// TestAlertPopupRebuiltWhileShown: an alert opened again while the alert
// pop-up is on screen rebuilds it with the alerts as they are now; once
// closed, it does not show again.
func TestAlertPopupRebuiltWhileShown(t *testing.T) {
	alert := AlertInfo{TargetID: []byte{7}, Label: "phone", Origin: keystore.AlertOriginDuress, Ts: time.Now()}
	m := newModel(TUIParams{MyAddr: "a.onion", OpenAlerts: func() []AlertInfo { return []AlertInfo{alert} }})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	m = next.(model)

	next, _ = m.Update(alertOpenedMsg(alert))
	m = next.(model)
	if !m.textPopupMode || !strings.Contains(m.textPopupContent, "coercion") {
		t.Fatalf("duress alert not shown:\n%s", m.textPopupContent)
	}
	alert.Origin = keystore.AlertOriginSelf
	alert.Reason = keystore.SelfReasonCommand
	next, _ = m.Update(alertOpenedMsg(alert))
	m = next.(model)
	if !m.textPopupMode || !strings.Contains(m.textPopupContent, "destroyed its own real identities") || m.alertPopupPending {
		t.Fatalf("pop-up not rebuilt with the self-alert (pending %v):\n%s", m.alertPopupPending, m.textPopupContent)
	}
	m.inputBlockedUntil = time.Time{}
	for range 2 {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m = next.(model)
	}
	if m.textPopupMode {
		t.Fatalf("alert pop-up shown again after closing:\n%s", m.textPopupContent)
	}
}

// TestSelfDestroyedAskAfterAlert: the question about a sibling that
// destroyed itself waits until the alert pop-up about it was shown.
func TestSelfDestroyedAskAfterAlert(t *testing.T) {
	alert := AlertInfo{TargetID: []byte{7}, Label: "phone", Origin: keystore.AlertOriginSelf, Reason: keystore.SelfReasonCommand, Ts: time.Now()}
	m := newModel(TUIParams{
		MyAddr:     "a.onion",
		OpenAlerts: func() []AlertInfo { return []AlertInfo{alert} },
		SelfDestroyedAsks: func() []SelfDestroyedAsk {
			return []SelfDestroyedAsk{{DeviceID: []byte{7}, Text: "phone destroyed itself"}}
		},
		SelfDestroyedSeen: func([]byte) error { return nil },
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	m = next.(model)
	m.choiceTrigger()
	if m.choice != nil {
		t.Fatalf("question opened before the alert pop-up: %q", m.choice.text)
	}
	next, _ = m.Update(alertOpenedMsg(alert))
	m = next.(model)
	if !m.textPopupMode {
		t.Fatal("alert pop-up not shown")
	}
	m.textPopupMode = false
	m.choiceTrigger()
	if m.choice == nil || m.choice.text != "phone destroyed itself" {
		t.Fatal("question not opened after the alert pop-up")
	}
}
