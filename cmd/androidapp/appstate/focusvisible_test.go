package appstate

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

// TestEnsureFocusedVisibleScrollsToField: with the area shrunk, a
// focused field below the visible part of a scrollable page is scrolled
// fully into view.
func TestEnsureFocusedVisibleScrollsToField(t *testing.T) {
	box := container.NewVBox()
	for range 30 {
		box.Add(widget.NewLabel("row"))
	}
	field := widget.NewEntry()
	box.Add(field)
	scroll := container.NewVScroll(box)
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)
	n.Push(func() fyne.CanvasObject { return scroll })
	win.Resize(fyne.NewSize(300, 600))
	win.Canvas().Focus(field)
	win.Resize(fyne.NewSize(300, 300))

	ensureFocusedVisible(win, win.Content().(*fyne.Container).Objects[0])

	drv := fyne.CurrentApp().Driver()
	top := drv.AbsolutePositionForObject(field).Y - drv.AbsolutePositionForObject(scroll).Y
	if scroll.Offset.Y == 0 || top < 0 || top+field.Size().Height > scroll.Size().Height {
		t.Fatalf("field not visible: offset %v, top %v, height %v, viewport %v", scroll.Offset.Y, top, field.Size().Height, scroll.Size().Height)
	}
}
