package camera

import (
	"errors"
	"sync"
	"testing"
)

func resetState() {
	mu.Lock()
	pending, pendingFrame = nil, nil
	mu.Unlock()
}

func TestDeliverFrameForwardsEveryFrameUntilDone(t *testing.T) {
	resetState()
	var got []string
	setPendingFrame(func(text string) bool {
		got = append(got, text)
		return text == "last"
	})
	if deliverFrame("a") {
		t.Fatal("deliverFrame(a) = true, want false")
	}
	if deliverFrame("a") {
		t.Fatal("a repeated frame must still reach the callback and return false")
	}
	if !deliverFrame("last") {
		t.Fatal("deliverFrame(last) = false, want true")
	}
	if len(got) != 3 || got[0] != "a" || got[1] != "a" || got[2] != "last" {
		t.Fatalf("frames = %v, want [a a last]", got)
	}
}

func TestDeliverFrameWithoutCallbackIsNoOp(t *testing.T) {
	resetState()
	if deliverFrame("x") {
		t.Fatal("deliverFrame with no callback = true, want false")
	}
}

func TestDeliverCallsOnceAndClearsBothCallbacks(t *testing.T) {
	resetState()
	calls := 0
	var gotErr error
	setPending(func(err error) { calls++; gotErr = err })
	setPendingFrame(func(string) bool { t.Error("frame callback after deliver"); return false })

	deliver(ErrCancelled)
	deliver(errors.New("second"))
	deliverFrame("late")

	if calls != 1 {
		t.Fatalf("onDone called %d times, want 1", calls)
	}
	if !errors.Is(gotErr, ErrCancelled) {
		t.Fatalf("err = %v, want ErrCancelled", gotErr)
	}
}

func TestSetPendingReplacesPreviousCallback(t *testing.T) {
	resetState()
	first, second := 0, 0
	setPending(func(error) { first++ })
	setPending(func(error) { second++ })
	deliver(nil)
	if first != 0 || second != 1 {
		t.Fatalf("first=%d second=%d, want 0 and 1", first, second)
	}
}

func TestDeliverConcurrentWithFrames(t *testing.T) {
	resetState()
	var mu2 sync.Mutex
	done := 0
	setPending(func(error) { mu2.Lock(); done++; mu2.Unlock() })
	setPendingFrame(func(string) bool { return false })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				deliverFrame("f")
			}
		})
	}
	wg.Go(func() { deliver(nil) })
	wg.Go(func() { deliver(nil) })
	wg.Wait()
	if done != 1 {
		t.Fatalf("onDone called %d times, want 1", done)
	}
}

func TestStubScanContinuousReportsError(t *testing.T) {
	resetState()
	var gotErr error
	ScanContinuous("label", "done", func(string) bool { return false }, func(err error) { gotErr = err })
	if gotErr == nil {
		t.Fatal("ScanContinuous outside Android must report an error to onDone")
	}
	ScanContinuous("label", "done", nil, nil) // must not panic
	RequestFinish()
	UpdateLabel("x")
}
