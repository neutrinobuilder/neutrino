//go:build !android

package multicastlock

// Acquire is a no-op outside Android: desktop systems deliver multicast
// to every socket joined to the group.
func Acquire() error { return nil }

// Release is a no-op outside Android, symmetric to Acquire.
func Release() error { return nil }
