package mobile

import "sync/atomic"

var inputHook atomic.Pointer[func()]

// SetInputHook registers f, called by the mobile driver at every touch
// and every key press, before the event is delivered; nil removes it.
// An app uses it to tell real use from inactivity, e.g. for an
// inactivity lock.
func SetInputHook(f func()) {
	if f == nil {
		inputHook.Store(nil)
		return
	}
	inputHook.Store(&f)
}

// RunInputHook calls the registered hook, if any; called by the driver.
func RunInputHook() {
	if f := inputHook.Load(); f != nil {
		(*f)()
	}
}
