package chat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"neutrino/internal/client"
	"neutrino/internal/config"
)

// TestAcceptIncomingResendsUntilFirstChunk: the acceptance of a file is
// resent until the first chunk arrives, as fileAcceptRetryMsg on desktop,
// and stops after it.
func TestAcceptIncomingResendsUntilFirstChunk(t *testing.T) {
	var accepts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			if strings.Contains(string(data), `"file_accept"`) {
				accepts.Add(1)
			}
		}
	}))
	defer srv.Close()
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	cfg := config.Default()
	cfg.FileAcceptRetryInterval = "50ms"
	prev := fileCfg()
	SetFileTransferConfig(cfg)
	defer SetFileTransferConfig(prev)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli := client.New("127.0.0.1", 0, "alice", "", false, client.DeviceAuth{})
	cli.Conn = conn
	r := &RoomState{Cli: cli, Ctx: ctx, MyUsername: "alice"}
	it := &IncomingTransfer{TransferID: "t1", FromUserID: "u-bob"}
	r.setIncomingTransfer("t1", it)

	r.AcceptIncoming(it)
	deadline := time.Now().Add(5 * time.Second)
	for accepts.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("acceptance sent %d times, want resends while no chunk arrives", accepts.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	it.gotChunk.Store(true)
	time.Sleep(150 * time.Millisecond)
	n := accepts.Load()
	time.Sleep(200 * time.Millisecond)
	if accepts.Load() != n {
		t.Fatal("acceptance still resent after the first chunk")
	}
}
