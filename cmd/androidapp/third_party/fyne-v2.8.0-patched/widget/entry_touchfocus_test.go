package widget_test

import (
	"testing"

	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

// The entry takes the focus when the touch is released, not when it goes
// down: a touch that becomes a page drag (TouchCancel) never focuses it.
func TestEntry_TouchFocusOnRelease(t *testing.T) {
	entry := widget.NewEntry()
	w := test.NewTempWindow(t, entry)
	ev := &mobile.TouchEvent{}
	entry.TouchDown(ev)
	if w.Canvas().Focused() != nil {
		t.Fatal("focused as the touch went down")
	}
	entry.TouchCancel(ev)
	if w.Canvas().Focused() != nil {
		t.Fatal("focused after a cancelled touch")
	}
	entry.TouchDown(ev)
	entry.TouchUp(ev)
	if w.Canvas().Focused() != entry {
		t.Fatal("not focused after the touch was released")
	}
	if !entry.PassesVerticalDrag() {
		t.Error("single-line entry must pass vertical drags")
	}
	if widget.NewMultiLineEntry().PassesVerticalDrag() {
		t.Error("multi-line entry must keep vertical drags")
	}
}
