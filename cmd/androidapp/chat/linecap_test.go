package chat

import (
	"fmt"
	"testing"

	"neutrino/internal/config"
)

// TestRoomLinesCapped: a room keeps room_max_lines lines, the oldest
// dropped first, and our own dropped messages leave the ack tracking.
func TestRoomLinesCapped(t *testing.T) {
	cfg := config.Default()
	cfg.RoomMaxLines = 4
	SetFileTransferConfig(cfg)
	t.Cleanup(func() { SetFileTransferConfig(config.Default()) })
	r := &RoomState{}
	for i := range 6 {
		l := &Line{Text: fmt.Sprint(i), MsgID: uint64(i + 1), Own: true}
		r.registerSentLine(l)
		r.AppendLine(l)
	}
	lines := r.SnapshotLines()
	if len(lines) != 4 || lines[0].Text != "2" {
		t.Fatalf("%d lines, first %q: want the last 4", len(lines), lines[0].Text)
	}
	if len(r.pendingAckLines) != 4 {
		t.Fatalf("tracked for acks: %d, want 4", len(r.pendingAckLines))
	}
	if r.registerAck(1, "k") != nil {
		t.Fatal("an ack still reaches a dropped line")
	}
}
