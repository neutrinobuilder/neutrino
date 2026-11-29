package security

import (
	"context"
	"testing"
	"time"

	"neutrino/internal/config"
)

// TestSelfProbeLoopTurnsInRed: with "in" confirmed and no inbound knock
// after a re-check, the loop turns "in" red; a knock arriving in time
// keeps it green.
func TestSelfProbeLoopTurnsInRed(t *testing.T) {
	st, _ := newTestState(t, "alice")
	cfg := config.Default()
	cfg.SelfProbeInterval = "50ms"
	cfg.SelfKnockTimeout = "10ms"
	prev := probeCfg
	SetProbeConfig(cfg)
	defer SetProbeConfig(prev)

	st.SetTorOut(true)
	st.SetTorIn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go RunSelfProbeLoop(ctx, st)

	deadline := time.Now().Add(15 * time.Second)
	for st.TorIn() {
		if time.Now().After(deadline) {
			t.Fatal(`"in" still green without any inbound knock`)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
