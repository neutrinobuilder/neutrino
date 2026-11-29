// Package screenlock reports when the device screen turns off, so the
// interface locks at once, as the desktop does on the OS session lock.
package screenlock

import "sync"

var (
	mu   sync.Mutex
	subs []chan struct{}
)

// notify wakes every Watch channel without blocking: a signal already
// pending is enough.
func notify() {
	mu.Lock()
	defer mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// subscribe returns a new channel signalled by notify.
func subscribe() <-chan struct{} {
	ch := make(chan struct{}, 1)
	mu.Lock()
	subs = append(subs, ch)
	mu.Unlock()
	return ch
}
