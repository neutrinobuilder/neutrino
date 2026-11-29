package security

import (
	"testing"

	"neutrino/internal/shared"
)

// TestDispatchGraphNewsIsNoInvite: a graph_news knock, whose news the
// keystore applied when opening it, is not taken as a room invite, as on
// the desktop.
func TestDispatchGraphNewsIsNoInvite(t *testing.T) {
	st, _ := newTestState(t, "alice")
	if Dispatch(t.Context(), st, shared.KnockPayload{Type: "graph_news", FromUsername: "bob", FromIdentityPub: make([]byte, 32)}) {
		t.Fatal("graph_news taken as a room invite")
	}
}
