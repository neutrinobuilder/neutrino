package screenlock

import "testing"

// TestNotifyReachesEverySubscriber: each Watch channel gets the signal,
// and a burst of signals never blocks the sender.
func TestNotifyReachesEverySubscriber(t *testing.T) {
	a, b := subscribe(), subscribe()
	notify()
	notify()
	for _, ch := range []<-chan struct{}{a, b} {
		select {
		case <-ch:
		default:
			t.Fatal("subscriber not signalled")
		}
		select {
		case <-ch:
			t.Fatal("pending signals must coalesce into one")
		default:
		}
	}
}
