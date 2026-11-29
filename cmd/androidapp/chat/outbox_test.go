package chat

import (
	"context"
	"testing"
	"time"

	"neutrino/internal/client"
)

// Messages typed while the room has no connection wait in the outbox
// and leave in order once it is back.
func TestOutboxQueuesWhileDisconnectedThenFlushesInOrder(t *testing.T) {
	cli := client.New("127.0.0.1", 0, "me", "", false, client.DeviceAuth{})
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "me", MyKey: testKey("me")}
	for _, text := range []string{"one", "two"} {
		queued, _, err := r.SendText(r.Ctx, text, 0)
		if err != nil || !queued {
			t.Fatalf("send %q while disconnected: queued=%v err=%v", text, queued, err)
		}
	}
	if n := r.OutboxLen(); n != 2 {
		t.Fatalf("outbox = %d, want 2", n)
	}

	conn, frames := newCapturingWSConn(t)
	cli.Conn = conn
	r.FlushOutbox()
	if n := r.OutboxLen(); n != 0 {
		t.Fatalf("outbox after flush = %d", n)
	}
	for want := 0.0; want < 2; want++ {
		select {
		case f := <-frames:
			if f["mseq"] != want {
				t.Fatalf("frame mseq = %v, want %v", f["mseq"], want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("frame %v not sent", want)
		}
	}
}
