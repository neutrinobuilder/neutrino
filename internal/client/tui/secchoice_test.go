package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func lockPINModel(has bool, cleared *int) model {
	return model{
		setLockSecret:   func(string, bool, string, int) error { return nil },
		clearLockSecret: func() error { *cleared++; return nil },
		hasLockSecret:   func() bool { return has },
	}
}

// TestLockPINWithoutPINStartsSetup: no PIN, /sec-lock-pin goes straight
// to the setup flow.
func TestLockPINWithoutPINStartsSetup(t *testing.T) {
	var cleared int
	m := lockPINModel(false, &cleared)
	m.cmdLockPIN()
	if m.lockPINChoiceMode || m.pwdMode != 7 {
		t.Fatalf("choice=%v pwdMode=%d, want setup (7)", m.lockPINChoiceMode, m.pwdMode)
	}
}

// TestLockPINChoiceReplace: with a PIN, the first choice starts the setup.
func TestLockPINChoiceReplace(t *testing.T) {
	var cleared int
	m := lockPINModel(true, &cleared)
	m.cmdLockPIN()
	if !m.lockPINChoiceMode || m.pwdMode != 0 {
		t.Fatalf("choice=%v pwdMode=%d, want the choice popup", m.lockPINChoiceMode, m.pwdMode)
	}
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	fm := nm.(model)
	if fm.lockPINChoiceMode || fm.pwdMode != 7 || cleared != 0 {
		t.Fatalf("choice=%v pwdMode=%d cleared=%d, want setup", fm.lockPINChoiceMode, fm.pwdMode, cleared)
	}
}

// TestLockPINChoiceRemove: with a PIN, the second choice removes it.
func TestLockPINChoiceRemove(t *testing.T) {
	var cleared int
	m := lockPINModel(true, &cleared)
	m.cmdLockPIN()
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	nm, cmd := nm.(model).Update(tea.KeyMsg{Type: tea.KeyEnter})
	fm := nm.(model)
	if fm.lockPINChoiceMode || fm.pwdMode != 0 || cmd == nil {
		t.Fatalf("choice=%v pwdMode=%d cmd=%v", fm.lockPINChoiceMode, fm.pwdMode, cmd != nil)
	}
	cmd()
	if cleared != 1 {
		t.Fatalf("cleared=%d, want 1", cleared)
	}
}

// TestLockPINChoiceEscCancels: Esc closes the popup without changes.
func TestLockPINChoiceEscCancels(t *testing.T) {
	var cleared int
	m := lockPINModel(true, &cleared)
	m.cmdLockPIN()
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	fm := nm.(model)
	if fm.lockPINChoiceMode || fm.pwdMode != 0 || cmd != nil || cleared != 0 {
		t.Fatalf("choice=%v pwdMode=%d cmd=%v cleared=%d", fm.lockPINChoiceMode, fm.pwdMode, cmd != nil, cleared)
	}
}

// TestPasswdChoiceStartsFlow: each /sec-passwd choice starts its own
// masked flow (identity 1, decoy 5, device network 12); Esc cancels.
func TestPasswdChoiceStartsFlow(t *testing.T) {
	for choice, want := range []int{1, 5, 12} {
		m := model{
			changePassword:    func(string, string) error { return nil },
			setDuress:         func(string) error { return nil },
			changeNetPassword: func(string, string) error { return nil },
			passwdChoiceMode:  true,
		}
		var nm tea.Model = m
		for i := 0; i < choice; i++ {
			nm, _ = nm.(model).Update(tea.KeyMsg{Type: tea.KeyDown})
		}
		nm, _ = nm.(model).Update(tea.KeyMsg{Type: tea.KeyEnter})
		fm := nm.(model)
		if fm.passwdChoiceMode || fm.pwdMode != want {
			t.Fatalf("choice %d: popup=%v pwdMode=%d, want %d", choice, fm.passwdChoiceMode, fm.pwdMode, want)
		}
	}
	nm, _ := model{passwdChoiceMode: true}.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if fm := nm.(model); fm.passwdChoiceMode || fm.pwdMode != 0 {
		t.Fatalf("esc: popup=%v pwdMode=%d", fm.passwdChoiceMode, fm.pwdMode)
	}
}
