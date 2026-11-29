package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/widget"
)

// newTouchActionButton works around a Fyne upstream bug
// (fyne-io/fyne#5695): on mobile, with the keyboard open, the first tap on
// "Send" closes the keyboard but the button does not fire. Cause (vendored
// source, internal/driver/mobile/canvas.go, func (c *canvas) tapDown): EVERY
// tap outside the focused widget calls c.Unfocus() at once, BEFORE the
// gesture completes, which hides the keyboard (keyboard.go:
// hideVirtualKeyboard). Hiding the keyboard shrinks the window insets, but
// the relayout arrives after the touch is released, so the hit-test in
// tapUp (where Fyne decides which widget was tapped, and whether to call
// Tapped()) still uses the old positions and often lands on another widget
// or none.
//
// mobile.Touchable (fyne.io/fyne/v2/driver/mobile) offers
// TouchDown/TouchUp/TouchCancel: tapDown calls TouchDown right after the
// initial hit-test, BEFORE c.Unfocus()/hideVirtualKeyboard, against the
// stable layout. A button that also implements Touchable and fires on
// TouchDown never misses the first tap. The desktop driver (glfw) never
// calls TouchDown, so on desktop the button behaves like a plain
// widget.Button through OnTapped; the touchFired guard below prevents a
// double run should both TouchDown and Tapped() fire for the same gesture
// on mobile.
type touchActionButton struct {
	widget.Button
	action     func()
	touchFired bool
}

// newTouchActionButton creates a button that runs action on the first
// valid tap: on Android through TouchDown (see above), on desktop through
// the normal click/Tapped. Same signature as widget.NewButton.
func newTouchActionButton(label string, action func()) *touchActionButton {
	b := &touchActionButton{action: action}
	b.Text = label
	b.OnTapped = func() {
		if b.touchFired {
			// Already run by TouchDown for this same gesture (mobile): skip a second
			// send if Tapped() fires too.
			b.touchFired = false
			return
		}
		action()
	}
	b.ExtendBaseWidget(b)
	return b
}

func (b *touchActionButton) TouchDown(*mobile.TouchEvent) {
	b.touchFired = true
	b.action()
}

func (b *touchActionButton) TouchUp(*mobile.TouchEvent) {}

func (b *touchActionButton) TouchCancel(*mobile.TouchEvent) {
	// Interrupted gesture (e.g. a drag off the button) with no Tapped(): do not
	// leave touchFired set for the next tap.
	b.touchFired = false
}

var _ fyne.Widget = (*touchActionButton)(nil)
var _ mobile.Touchable = (*touchActionButton)(nil)
