//go:build !android

package camera

import "errors"

// ScanContinuous is a no-op outside Android: no native/JNI camera there,
// symmetric to keepalive.Start/Stop.
func ScanContinuous(label, doneLabel string, onFrame func(text string) bool, onDone func(err error)) {
	if onDone == nil {
		return
	}
	onDone(errors.New("camera scanning is only available on Android"))
}

// RequestFinish is a no-op outside Android (no Activity to close).
func RequestFinish() {}

// UpdateLabel is a no-op outside Android (no Activity whose label to update).
func UpdateLabel(text string) {}
