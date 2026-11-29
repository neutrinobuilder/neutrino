//go:build !android

package keepalive

// Start is a no-op outside Android, no process to keep alive in the
// background on desktop, and no JNI available there.
func Start(text string) error { return nil }

// Stop is a no-op outside Android, symmetric to Start.
func Stop() error { return nil }
