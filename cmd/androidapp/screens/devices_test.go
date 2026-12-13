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

// TestResetDevicePromptsClearsProbeQuestions: a question at the end of a
// probe cycle still open, or put off, when the session ends does not
// block or hide the questions of the next session.
func TestResetDevicePromptsClearsProbeQuestions(t *testing.T) {
	probeAskOpen = true
	probeAskLater["left:x"] = true
	restoreAskOpen = true
	resetDevicePrompts()
	if probeAskOpen || len(probeAskLater) != 0 || restoreAskOpen {
		t.Fatalf("after reset: probeAskOpen %v, probeAskLater %v, restoreAskOpen %v", probeAskOpen, probeAskLater, restoreAskOpen)
	}
}
