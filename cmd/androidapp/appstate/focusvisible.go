package appstate

import (
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
)

// focusVisibleLayout lays its objects out like a Stack and, whenever the
// area it gets shrinks (the soft keyboard opening reduces the window's
// interactive area), scrolls the focused field back into view: the
// keyboard would otherwise cover a field near the bottom of a scrollable
// page.
type focusVisibleLayout struct {
	win   fyne.Window
	lastH float32
}

func (l *focusVisibleLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	var min fyne.Size
	for _, o := range objects {
		min = min.Max(o.MinSize())
	}
	return min
}

func (l *focusVisibleLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	for _, o := range objects {
		o.Move(fyne.NewPos(0, 0))
		o.Resize(size)
	}
	shrank := l.lastH > 0 && size.Height < l.lastH
	l.lastH = size.Height
	if !shrank || len(objects) == 0 {
		return
	}
	// After the pass that resizes the page, so the scroll containers
	// already have their new size.
	root := objects[0]
	time.AfterFunc(50*time.Millisecond, func() {
		fyne.Do(func() { ensureFocusedVisible(l.win, root) })
	})
}

// ensureFocusedVisible scrolls every scroll container enclosing the
// focused object of win (searched under root) so the object is fully
// visible inside it.
func ensureFocusedVisible(win fyne.Window, root fyne.CanvasObject) {
	focused, ok := win.Canvas().Focused().(fyne.CanvasObject)
	if !ok || focused == nil {
		return
	}
	path := pathTo(root, focused)
	if path == nil {
		return
	}
	drv := fyne.CurrentApp().Driver()
	pad := theme.Padding()
	for i := len(path) - 1; i >= 0; i-- {
		scroll, ok := path[i].(*container.Scroll)
		if !ok {
			continue
		}
		top := drv.AbsolutePositionForObject(focused).Y - drv.AbsolutePositionForObject(scroll).Y
		bottom := top + focused.Size().Height
		off := scroll.Offset
		switch {
		case bottom+pad > scroll.Size().Height:
			off.Y += bottom + pad - scroll.Size().Height
		case top < 0:
			off.Y += top - pad
		default:
			continue
		}
		scroll.ScrollToOffset(off)
	}
}

// pathTo returns the objects from root down to target (both included),
// through containers and scroll containers, nil if target is not under
// root.
func pathTo(root, target fyne.CanvasObject) []fyne.CanvasObject {
	if root == target {
		return []fyne.CanvasObject{root}
	}
	var children []fyne.CanvasObject
	switch o := root.(type) {
	case *fyne.Container:
		children = o.Objects
	case *container.Scroll:
		children = []fyne.CanvasObject{o.Content}
	}
	for _, c := range children {
		if c == nil {
			continue
		}
		if p := pathTo(c, target); p != nil {
			return append([]fyne.CanvasObject{root}, p...)
		}
	}
	return nil
}
