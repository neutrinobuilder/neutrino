// Package usbnuke reports every new USB data connection (the phone on a
// computer in data mode, or a data device attached to it), the trigger
// of usb_nuke_enabled.
package usbnuke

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
