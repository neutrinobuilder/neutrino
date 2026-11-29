//go:build !android

package screenlock

// Watch returns a channel never signalled outside Android: there is no
// screen-off broadcast to listen to.
func Watch() (<-chan struct{}, error) {
	return subscribe(), nil
}
