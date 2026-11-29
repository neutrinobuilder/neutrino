package screens

import "testing"

// TestTouchActionButtonTouchDownFires checks the mobile path: TouchDown
// must run the action. That is the point of this widget (see
// touchbutton.go): the mobile driver hit-tests it BEFORE
// c.Unfocus()/hideVirtualKeyboard, so it is not affected by upstream bug
// #5695.
func TestTouchActionButtonTouchDownFires(t *testing.T) {
	calls := 0
	b := newTouchActionButton("Send", func() { calls++ })

	b.TouchDown(nil)

	if calls != 1 {
		t.Fatalf("TouchDown: action run %d times, want 1", calls)
	}
}

// TestTouchActionButtonNoDoubleFire checks that if both TouchDown AND the
// following Tapped() fire for the same gesture on mobile, the action does
// not run twice (a duplicate send).
func TestTouchActionButtonNoDoubleFire(t *testing.T) {
	calls := 0
	b := newTouchActionButton("Send", func() { calls++ })

	b.TouchDown(nil)
	b.OnTapped() // simulates Tapped(), which still fires after TouchDown

	if calls != 1 {
		t.Fatalf("TouchDown+Tapped: action run %d times, want 1 (no double send)", calls)
	}
}

// TestTouchActionButtonDesktopTapped checks the desktop path (mouse click,
// never a TouchDown): Tapped() alone runs the action, as for any
// widget.Button.
func TestTouchActionButtonDesktopTapped(t *testing.T) {
	calls := 0
	b := newTouchActionButton("Send", func() { calls++ })

	b.OnTapped()

	if calls != 1 {
		t.Fatalf("Tapped without TouchDown: action run %d times, want 1", calls)
	}
}

// TestTouchActionButtonTouchCancelResets checks that an interrupted
// gesture (TouchCancel, e.g. a drag off the button) with no Tapped() does
// not leave touchFired set for the next touch, which would otherwise make
// the NEXT Tapped() be ignored.
func TestTouchActionButtonTouchCancelResets(t *testing.T) {
	calls := 0
	b := newTouchActionButton("Send", func() { calls++ })

	b.TouchDown(nil)
	b.TouchCancel(nil)
	calls = 0 // reset the TouchDown count above, check only the next touch

	b.OnTapped()

	if calls != 1 {
		t.Fatalf("Tapped after TouchCancel: action run %d times, want 1", calls)
	}
}
