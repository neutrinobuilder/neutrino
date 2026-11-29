package appstate

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

// inTree reports whether target is reachable from o through containers.
func inTree(o, target fyne.CanvasObject) bool {
	if o == target {
		return true
	}
	if c, ok := o.(*fyne.Container); ok {
		for _, child := range c.Objects {
			if inTree(child, target) {
				return true
			}
		}
	}
	return false
}

// TestLockHidesContentAndOverlays: while locked, the screen leaves the
// drawn tree and no overlay (open before or during the lock) is on the
// canvas; at unlock both come back, overlays in their order.
func TestLockHidesContentAndOverlays(t *testing.T) {
	real := test.NewTempWindow(t, widget.NewLabel("x"))
	win := NewGatedWindow(real)
	n := NewNavigator(win)
	page := widget.NewLabel("secret room")
	n.Push(func() fyne.CanvasObject { return page })

	before := widget.NewLabel("dialog before lock")
	win.Canvas().Overlays().Add(before)
	lockScreen := widget.NewLabel("lock")
	n.ShowLockOverlay(lockScreen)

	if inTree(real.Content(), page) {
		t.Fatal("the screen is still drawn while locked")
	}
	if !inTree(real.Content(), lockScreen) {
		t.Fatal("the lock screen is not drawn")
	}
	during := widget.NewLabel("invite during lock")
	win.Canvas().Overlays().Add(during)
	if got := real.Canvas().Overlays().List(); len(got) != 0 {
		t.Fatalf("%d overlays on the canvas while locked, want 0", len(got))
	}

	n.HideLockOverlay()
	if !inTree(real.Content(), page) || inTree(real.Content(), lockScreen) {
		t.Fatal("unlock did not restore the screen")
	}
	got := real.Canvas().Overlays().List()
	if len(got) != 2 || got[0] != before || got[1] != during {
		t.Fatalf("overlays after unlock = %v, want [before during]", got)
	}
}

// TestLockGateRemoveWhileLocked: an overlay closed while held back does
// not come back at unlock.
func TestLockGateRemoveWhileLocked(t *testing.T) {
	real := test.NewTempWindow(t, widget.NewLabel("x"))
	win := NewGatedWindow(real)
	n := NewNavigator(win)
	d := widget.NewLabel("dialog")
	win.Canvas().Overlays().Add(d)
	n.ShowLockOverlay(widget.NewLabel("lock"))
	win.Canvas().Overlays().Remove(d)
	n.HideLockOverlay()
	if got := real.Canvas().Overlays().List(); len(got) != 0 {
		t.Fatalf("%d overlays after unlock, want 0", len(got))
	}
}

// TestLockHoldsRealDialog: a Fyne dialog shown during the lock stays off
// the canvas and appears at unlock; hiding it afterwards removes it.
func TestLockHoldsRealDialog(t *testing.T) {
	real := test.NewTempWindow(t, widget.NewLabel("x"))
	win := NewGatedWindow(real)
	n := NewNavigator(win)
	n.ShowLockOverlay(widget.NewLabel("lock"))
	d := dialog.NewInformation("invite", "desk invites you", win)
	d.Show()
	if got := real.Canvas().Overlays().List(); len(got) != 0 {
		t.Fatalf("dialog on the canvas while locked (%d overlays)", len(got))
	}
	n.HideLockOverlay()
	if got := real.Canvas().Overlays().List(); len(got) != 1 {
		t.Fatalf("%d overlays after unlock, want 1", len(got))
	}
	d.Hide()
	if got := real.Canvas().Overlays().List(); len(got) != 0 {
		t.Fatalf("%d overlays after Hide, want 0", len(got))
	}
}

// TestLockRemovesFocusFromScreen: a field of the screen holding the focus
// (a page field such as the contact URI, a room's input) loses it at
// lock (keys go to the focused widget only) and does not get it back at
// unlock.
func TestLockRemovesFocusFromScreen(t *testing.T) {
	for _, name := range []string{"contact URI", "room input"} {
		t.Run(name, func(t *testing.T) {
			real := test.NewTempWindow(t, widget.NewLabel("x"))
			win := NewGatedWindow(real)
			n := NewNavigator(win)
			field := widget.NewEntry()
			n.Push(func() fyne.CanvasObject { return field })
			win.Canvas().Focus(field)
			if win.Canvas().Focused() != field {
				t.Fatal("setup: the field does not hold the focus")
			}

			n.ShowLockOverlay(widget.NewLabel("lock"))
			if f := win.Canvas().Focused(); f != nil {
				t.Fatalf("focus while locked = %v, want none", f)
			}
			n.HideLockOverlay()
			if win.Canvas().Focused() == field {
				t.Fatal("the field got the focus back at unlock")
			}
		})
	}
}

// TestLockRemovesFocusBehindDialog: with a dialog open over the screen,
// the screen's focused field loses the focus too.
func TestLockRemovesFocusBehindDialog(t *testing.T) {
	real := test.NewTempWindow(t, widget.NewLabel("x"))
	win := NewGatedWindow(real)
	n := NewNavigator(win)
	field := widget.NewEntry()
	n.Push(func() fyne.CanvasObject { return field })
	win.Canvas().Focus(field)
	d := dialog.NewInformation("invite", "desk invites you", win)
	d.Show()

	n.ShowLockOverlay(widget.NewLabel("lock"))
	if f := win.Canvas().Focused(); f != nil {
		t.Fatalf("focus while locked = %v, want none", f)
	}
}
