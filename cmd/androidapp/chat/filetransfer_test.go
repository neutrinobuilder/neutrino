package chat

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestProgressSnapshot(t *testing.T) {
	p := &Progress{Label: "file.bin", Outgoing: true, total: 100}
	p.addDone(30)
	p.addDone(20)

	total, done, failed, complete, _, _, _ := p.Snapshot()
	if total != 100 || done != 50 || failed || complete {
		t.Errorf("Snapshot = (%d,%d,%v,%v), want (100,50,false,false)", total, done, failed, complete)
	}

	p.setComplete(false)
	_, _, failed, complete, _, _, _ = p.Snapshot()
	if failed || !complete {
		t.Errorf("after setComplete(false): failed=%v complete=%v, want false/true", failed, complete)
	}
}

func TestProgressSetCompleteFailed(t *testing.T) {
	p := &Progress{total: 100}
	p.setComplete(true)
	_, _, failed, complete, _, _, _ := p.Snapshot()
	if !failed || !complete {
		t.Errorf("after setComplete(true): failed=%v complete=%v, want true/true", failed, complete)
	}
}

func TestProgressRegistryPreservesInsertionOrder(t *testing.T) {
	reg := NewProgressRegistry()
	reg.Add("t3", &Progress{Label: "third"})
	reg.Add("t1", &Progress{Label: "first"})
	reg.Add("t2", &Progress{Label: "second"})

	got := reg.Snapshot()
	if len(got) != 3 {
		t.Fatalf("Snapshot: want 3 entry, got %d", len(got))
	}
	want := []string{"third", "first", "second"}
	for i, p := range got {
		if p.Label != want[i] {
			t.Errorf("Snapshot[%d].Label = %q, want %q", i, p.Label, want[i])
		}
	}
}

func TestProgressRegistryAddReplacesSameIDWithoutReordering(t *testing.T) {
	reg := NewProgressRegistry()
	reg.Add("t1", &Progress{Label: "first-v1"})
	reg.Add("t2", &Progress{Label: "second"})
	reg.Add("t1", &Progress{Label: "first-v2"}) // same ID: replaces, does not duplicate

	got := reg.Snapshot()
	if len(got) != 2 {
		t.Fatalf("want 2 entry (no duplicate), got %d", len(got))
	}
	if got[0].Label != "first-v2" {
		t.Errorf("got[0].Label = %q, want the updated value in the original position", got[0].Label)
	}
}

// TestConcurrentRoomStateMapsNoRace: promotions, outgoingTransfers,
// outgoingTransfersSending and incomingTransfers are written by different
// goroutines (network, "Send"/"Reject" taps); each group has its own mutex
// and accessors. Under -race the test fails on any detected data race,
// even without a crash in the run. promotions is written here directly
// under promotionsMu (same package, unexported fields reachable) to
// simulate ApplyRelPromote without a working *client.Client.
func TestConcurrentRoomStateMapsNoRace(t *testing.T) {
	r := &RoomState{}
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Simulates the network goroutine (Dispatch/ApplyRelPromote) recording a
	// promotion.
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			r.promotionsMu.Lock()
			r.promotionFor("bob").PeerPromoted = true
			r.promotionsMu.Unlock()
		}
	})
	// Simulates the readers (member grid on the UI thread,
	// MemberDeviceKnown from a file send).
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = r.MemberDeviceKnown("bob")
			r.promotionsMu.Lock()
			_ = r.promotions["bob"]
			r.promotionsMu.Unlock()
		}
	})

	// Simulates the "Send" tap (screens/filetransfer.go, SendFile) creating
	// new outgoing transfers.
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("out-%d", i%5)
			r.setOutgoingTransfer(id, &OutgoingTransfer{TransferID: id})
		}
	})
	// Simulates handleFileAccept (network goroutine) moving the transfer to
	// "sending", and handleFileReject/timeout deleting it.
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("out-%d", i%5)
			if ft := r.getOutgoingTransfer(id); ft != nil {
				r.moveOutgoingTransferToSending(id, ft)
			}
			r.deleteOutgoingTransfer(id)
			_ = r.getOutgoingTransferSending(id)
		}
	})

	// Simulates handleFileOffer (network) and RejectIncomingOffer ("Reject"
	// tap in the UI) on incoming transfers.
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("in-%d", i%5)
			r.setIncomingTransfer(id, &IncomingTransfer{TransferID: id})
		}
	})
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("in-%d", i%5)
			r.deleteIncomingTransfer(id)
			_ = r.incomingTransfersSnapshot()
		}
	})

	// Simulates Dispatch adding and removing online users
	// (init/user_joined/user_left, all written to online) and the many
	// external readers (runRoomWatchdog, member grid,
	// eligibleFileRecipients...).
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.usersMu.Lock()
			r.online = append(r.online, testKey("dave"))
			if len(r.online) > 10 {
				r.online = r.online[1:]
			}
			r.usersMu.Unlock()
		}
	})
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = r.OnlineSnapshot()
			_ = r.AnyoneJoined()
		}
	})

	// Simulates registerSentLine/registerAck (network) against AckedByFor
	// (tap on the "✓N" counter in screens/room_tab.go).
	line := &Line{MsgID: 42}
	r.registerSentLine(line)
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.registerAck(42, "eve")
		}
	})
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = r.AckedByFor(42)
		}
	})

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}
