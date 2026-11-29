package screens

import (
	"testing"
)

// TestConfirmCodesResetPerSession: the confirmation codes waiting to be
// shown are dropped when the session changes identity.
func TestConfirmCodesResetPerSession(t *testing.T) {
	resetDevicePrompts()
	defer resetDevicePrompts()
	devicePrompts.mu.Lock()
	devicePrompts.codes = append(devicePrompts.codes, [2]string{"tablet", "ABCDEFGH"})
	devicePrompts.mu.Unlock()
	resetDevicePrompts()
	devicePrompts.mu.Lock()
	defer devicePrompts.mu.Unlock()
	if len(devicePrompts.codes) != 0 {
		t.Fatal("a code of the previous session is still waiting")
	}
}
