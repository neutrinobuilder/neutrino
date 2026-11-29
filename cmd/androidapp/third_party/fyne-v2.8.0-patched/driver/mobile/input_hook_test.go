package mobile

import "testing"

func TestInputHook(t *testing.T) {
	n := 0
	SetInputHook(func() { n++ })
	RunInputHook()
	SetInputHook(nil)
	RunInputHook()
	if n != 1 {
		t.Fatalf("hook ran %d times, want 1", n)
	}
}
