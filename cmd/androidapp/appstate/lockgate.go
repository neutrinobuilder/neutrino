package appstate

import (
	"fyne.io/fyne/v2"
)

// overlayGate holds back the window's overlays (dialogs, pop-ups) while
// the interface lock is active: the ones already open are taken off the
// canvas at lock, the ones opened during the lock (an invite, an error)
// are kept aside instead of being shown, and all of them come back, in
// order, at unlock. Nothing of the locked interface is drawn or receives
// input. Used only from the UI thread.
type overlayGate struct {
	real   func() fyne.OverlayStack
	locked bool
	held   []fyne.CanvasObject
}

func (g *overlayGate) lock() {
	if g.locked {
		return
	}
	g.locked = true
	stack := g.real()
	g.held = append([]fyne.CanvasObject(nil), stack.List()...)
	if len(g.held) > 0 {
		stack.Remove(g.held[0])
	}
}

func (g *overlayGate) unlock() {
	if !g.locked {
		return
	}
	g.locked = false
	held := g.held
	g.held = nil
	stack := g.real()
	for _, o := range held {
		stack.Add(o)
	}
}

// Add implements fyne.OverlayStack.
func (g *overlayGate) Add(o fyne.CanvasObject) {
	if o == nil {
		return
	}
	if g.locked {
		g.held = append(g.held, o)
		return
	}
	g.real().Add(o)
}

// List implements fyne.OverlayStack.
func (g *overlayGate) List() []fyne.CanvasObject {
	if g.locked {
		return g.held
	}
	return g.real().List()
}

// Remove implements fyne.OverlayStack: o and every overlay above it go.
func (g *overlayGate) Remove(o fyne.CanvasObject) {
	if g.locked {
		for i, h := range g.held {
			if h == o {
				g.held = g.held[:i]
				return
			}
		}
		return
	}
	g.real().Remove(o)
}

// Top implements fyne.OverlayStack.
func (g *overlayGate) Top() fyne.CanvasObject {
	if g.locked {
		if len(g.held) == 0 {
			return nil
		}
		return g.held[len(g.held)-1]
	}
	return g.real().Top()
}

// gatedCanvas is the window's canvas with its overlays behind the gate.
type gatedCanvas struct {
	fyne.Canvas
	gate *overlayGate
}

// Overlays implements fyne.Canvas.
func (c *gatedCanvas) Overlays() fyne.OverlayStack { return c.gate }

// gatedWindow is a window whose canvas keeps overlays behind the gate.
type gatedWindow struct {
	fyne.Window
	canvas *gatedCanvas
}

// Canvas implements fyne.Window.
func (w *gatedWindow) Canvas() fyne.Canvas { return w.canvas }

// NewGatedWindow wraps w so that every dialog and pop-up opened through
// it obeys the interface lock (see Navigator.ShowLockOverlay). The app
// uses the returned window everywhere instead of w.
func NewGatedWindow(w fyne.Window) fyne.Window {
	g := &overlayGate{real: func() fyne.OverlayStack { return w.Canvas().Overlays() }}
	return &gatedWindow{Window: w, canvas: &gatedCanvas{Canvas: w.Canvas(), gate: g}}
}
