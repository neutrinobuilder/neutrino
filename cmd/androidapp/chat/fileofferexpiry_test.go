package chat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/shared"
)

// newCapturingRoomState is newTestRoomState whose connection hands every
// frame the client writes to the returned channel.
func newCapturingRoomState(t *testing.T, myUsername string) (*RoomState, <-chan map[string]any) {
	t.Helper()
	frames := make(chan map[string]any, 64)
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
			var f map[string]any
			if json.Unmarshal(data, &f) == nil {
				frames <- f
			}
		}
	}))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	cli := client.New("127.0.0.1", 0, myUsername, "", false, client.DeviceAuth{})
	cli.Conn = conn
	return &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: myUsername, MyKey: testKey(myUsername)}, frames
}

// waitFrame returns the next captured frame of type typ, failing after a second.
func waitFrame(t *testing.T, frames <-chan map[string]any, typ string) map[string]any {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		select {
		case f := <-frames:
			if f["type"] == typ {
				return f
			}
		case <-deadline:
			t.Fatalf("no %q frame written", typ)
			return nil
		}
	}
}

// TestOfferDeadlineExpiresUnansweredRecipients: at the offer's deadline
// every recipient that did not answer is told the offer expired, and its
// acceptance arriving afterwards gets the same answer.
func TestOfferDeadlineExpiresUnansweredRecipients(t *testing.T) {
	orig := fileCfg()
	defer SetFileTransferConfig(orig)
	SetFileTransferConfig(config.Config{FileTransferOfferTimeout: "10ms"})

	r, frames := newCapturingRoomState(t, "alice")
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
	r.setOutgoingTransfer("t1", &OutgoingTransfer{
		TransferID: "t1", FileName: "f.txt",
		Pending:  map[shared.HexKey]bool{testKey("bob"): true},
		Progress: &Progress{},
	})

	r.watchFileOfferTimeout("t1")
	if f := waitFrame(t, frames, "file_offer_expired"); f["to_user_id"] != "u-bob" || f["transfer_id"] != "t1" {
		t.Fatalf("expiry frame %v, want to u-bob for t1", f)
	}

	r.handleFileAccept("t1", "u-bob")
	if f := waitFrame(t, frames, "file_offer_expired"); f["to_user_id"] != "u-bob" {
		t.Fatalf("late acceptance answered with %v", f)
	}
}

// TestExpiredRecipientNotReadmitted: once the send started toward whoever
// accepted in time, a recipient past the deadline is answered with the
// expiry instead of being readmitted into the send.
func TestExpiredRecipientNotReadmitted(t *testing.T) {
	r, frames := newCapturingRoomState(t, "alice")
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
	resumeCh := make(chan FileResumeEvent, 1)
	ft := &OutgoingTransfer{
		TransferID: "t1", FileName: "f.txt",
		Pending:  map[shared.HexKey]bool{testKey("bob"): true},
		ResumeCh: resumeCh,
	}
	r.moveOutgoingTransferToSending("t1", ft)
	r.expirePendingOffers(ft)
	waitFrame(t, frames, "file_offer_expired")

	r.handleFileAccept("t1", "u-bob")
	waitFrame(t, frames, "file_offer_expired")
	select {
	case ev := <-resumeCh:
		t.Fatalf("expired recipient readmitted: %+v", ev)
	default:
	}
}

// TestFileOfferExpiredClosesIncomingOffer: the expiry from the member who
// made the offer closes it; the same frame from anyone else is ignored.
func TestFileOfferExpiredClosesIncomingOffer(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	r.Cli.RegisterUser("u-carol", "carol", testPub("carol"))
	metaBlobB64, _, _ := f.buildOffer(t, "late.bin", []byte("content"))
	r.setVerifiedFileHash("t1", []byte("hash"))
	ready := make(chan *IncomingTransfer, 1)
	r.OnFileOfferReady = func(it *IncomingTransfer) { ready <- it }
	expired := make(chan *IncomingTransfer, 1)
	r.OnFileOfferExpired = func(it *IncomingTransfer) { expired <- it }

	r.handleFileOffer("u-bob", "t1", metaBlobB64)
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("OnFileOfferReady was never called")
	}

	r.handleFileOfferExpired("t1", "u-carol")
	if r.getIncomingTransfer("t1") == nil {
		t.Fatal("an expiry from another member closed the offer")
	}

	r.handleFileOfferExpired("t1", "u-bob")
	select {
	case it := <-expired:
		if it.FileName != "late.bin" {
			t.Fatalf("expired offer %q", it.FileName)
		}
	case <-time.After(time.Second):
		t.Fatal("OnFileOfferExpired was never called")
	}
	if r.getIncomingTransfer("t1") != nil {
		t.Fatal("the expired offer is still open")
	}
}
