//go:build !android

package usbnuke

// Watch returns a channel never signalled outside Android: there is no
// USB broadcast to listen to.
func Watch() (<-chan struct{}, error) {
	return subscribe(), nil
}
