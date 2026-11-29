// Package camera starts reading a QR code from the device's rear camera
// (CameraQrActivity, cmd/androidapp/camera_java/) and reports the result
// back to Go, used by the "From camera" buttons (screens/qrread.go,
// screens/qroptical.go).
// Lives in cmd/androidapp (not the root module), same choice as keepalive:
// no other root-module package needs it.
package camera

import (
	"errors"
	"sync"
)

// ErrCancelled is the error reported when the user closes CameraQrActivity
// without framing a QR code (back key), see CameraQrActivity.java,
// onDestroy: "cancelled" is the raw string arriving from there via JNI
// (launch_android.go), recognized here and replaced with this sentinel so
// callers can distinguish it from a real error with
// errors.Is(err, camera.ErrCancelled) instead of comparing text.
var ErrCancelled = errors.New("QR scan cancelled")

var (
	mu           sync.Mutex
	pending      func(err error)
	pendingFrame func(text string) bool
)

// setPending registers the callback for the end of the next scan:
// replaces any previous one not yet fired (one scan at a time: the caller
// must not start a second one while a CameraQrActivity is already open).
func setPending(cb func(err error)) {
	mu.Lock()
	pending = cb
	mu.Unlock()
}

// deliver invokes (and clears) the pending callback, called both by
// ScanContinuous on an Activity launch failure and by the native JNI
// method (launch_android.go) when CameraQrActivity closes.
func deliver(err error) {
	mu.Lock()
	cb := pending
	pending = nil
	pendingFrame = nil // the session is over
	mu.Unlock()
	if cb != nil {
		cb(err)
	}
}

// setPendingFrame registers the per-frame callback for the next scan
// (ScanContinuous), unlike pending/deliver above, it does NOT clear
// itself after a call: it stays active for the whole session, until
// deliver(...) closes the scan (see ScanContinuous, which sets both
// together).
func setPendingFrame(cb func(text string) bool) {
	mu.Lock()
	pendingFrame = cb
	mu.Unlock()
}

// deliverFrame invokes the current per-frame callback, if present, and
// returns its outcome ("stop now"), called by the native JNI method
// nativeOnQrFrame (launch_android.go) once per frame decoded.
func deliverFrame(text string) bool {
	mu.Lock()
	cb := pendingFrame
	mu.Unlock()
	if cb != nil {
		return cb(text)
	}
	return false
}
