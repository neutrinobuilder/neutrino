package chat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"neutrino/internal/client"
)

// newTestRoomStateNotifyingFirstRead is a variant of newTestRoomState
// (dispatch_test.go) whose test server closes firstRead as soon as it
// receives the first frame: a race-free sync point telling the test the
// first chunk has left, instead of polling a field written by the send
// goroutine without a lock (itself a data race under -race).
func newTestRoomStateNotifyingFirstRead(t *testing.T, myUsername string) (*RoomState, <-chan struct{}) {
	t.Helper()
	firstRead := make(chan struct{})
	var notified bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			if !notified {
				notified = true
				close(firstRead)
			}
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.CloseNow() })

	cli := client.New("127.0.0.1", 0, myUsername, "", false, client.DeviceAuth{})
	cli.Conn = conn
	return &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: myUsername}, firstRead
}

// TestStartSendingChunksExitsOnCtxCancelWhileWaitingForAck: the central
// select (waiting for ack/resume once the window is full) must listen to
// r.Ctx cancellation, otherwise a send goroutine stays blocked there until
// the 2-minute timeout after the room has closed. "slow" preset (window of
// 1 chunk) with a 2-chunk ciphertext: after the first send (real test WS
// connection, no ack ever arrives) the goroutine is surely blocked in the
// select; the test then cancels r.Ctx and checks a quick return, well
// below the 2-minute timeout.
func TestStartSendingChunksExitsOnCtxCancelWhileWaitingForAck(t *testing.T) {
	r, firstRead := newTestRoomStateNotifyingFirstRead(t, "me")
	ctx, cancel := context.WithCancel(context.Background())
	r.Ctx = ctx
	t.Cleanup(cancel)

	const transferID = "t1"
	ft := &OutgoingTransfer{
		TransferID: transferID,
		Ciphertext: make([]byte, 20*1024), // 2 chunks of 16KiB with the "slow" preset
		Preset:     "slow",
		Accepted:   []string{"bob-uid"},
		Progress:   &Progress{total: 20 * 1024},
	}
	r.moveOutgoingTransferToSending(transferID, ft)

	done := make(chan struct{})
	go func() {
		r.startSendingChunks(ft)
		close(done)
	}()

	// Wait until the first chunk has reached the test server (firstRead,
	// closed by the WS server at the first read): with window=1 and 2 chunks,
	// startSendingChunks is then surely blocked in the select waiting for an
	// ack that never comes.
	select {
	case <-firstRead:
	case <-time.After(2 * time.Second):
		t.Fatal("precondition: the first chunk never reached the test server")
	}
	time.Sleep(50 * time.Millisecond) // margin to get back into the select after the send

	select {
	case <-done:
		t.Fatal("startSendingChunks returned before the ctx was cancelled, test precondition not met")
	default:
	}

	cancel()

	select {
	case <-done:
		// want: a quick exit through the case <-r.Ctx.Done()
	case <-time.After(3 * time.Second):
		t.Fatal("startSendingChunks did not return within 3s of the ctx cancellation (ackTimeout is 2 minutes: the ctx.Done() case did not work)")
	}
}
