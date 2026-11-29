//go:build !android

package securewindow

// Set does nothing outside Android: there is no window flag to set.
func Set(bool) error { return nil }
