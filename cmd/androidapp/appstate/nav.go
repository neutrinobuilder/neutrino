package appstate

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
)

// Navigator is a minimal stack of full-screen pages. It handles only the
// forward/backward ordering between whole screens; confirmation popups
// remain dialog.ShowCustom* calls, never push/pop.
//
// Every screen still handles its own explicit "Back" button (touch), but
// the physical key/gesture Android back action is also wired to the same
// Pop(), see main.go, `w.Canvas().SetOnTypedKey` + `mobile.KeyBack`. Fyne
// exposes a hook on the physical key through `Canvas.SetOnTypedKey` when no
// widget has focus (otherwise the key goes to the focused widget, e.g. an
// Entry): there is no dedicated method like `SetOnBack`.
//
// root/content: root is the ONLY object ever passed to win.SetContent, a
// container.Stack holding `content` or, while the interface lock is
// active, only the lock screen (ShowLockOverlay/HideLockOverlay).
// `content` is where show()/SetRootContent write the current screen;
// it keeps changing while locked but is not drawn until unlock.
type Navigator struct {
	win          fyne.Window
	stack        []func() fyne.CanvasObject
	outlet       *fyne.Container
	content      *fyne.Container
	root         *fyne.Container
	gate         *overlayGate
	activityHook func()
}

// SetActivityHook registers the callback invoked by Push/Replace/Pop:
// populated by main.go with State.TouchActivity, resetting the interface
// lock's inactivity timer on every screen change. Nil to not register any
// (e.g. in the package's tests).
func (n *Navigator) SetActivityHook(cb func()) {
	n.activityHook = cb
}

// NewNavigator creates a Navigator bound to the app's main window:
// immediately installs its own permanent root container on win.SetContent,
// never touched directly again by any external caller (see the comment on
// the root field).
func NewNavigator(win fyne.Window) *Navigator {
	content := container.NewStack()
	root := container.New(&focusVisibleLayout{win: win}, content)
	win.SetContent(root)
	n := &Navigator{win: win, content: content, root: root}
	if gw, ok := win.(*gatedWindow); ok {
		n.gate = gw.canvas.gate
	}
	return n
}

// SetOutlet makes subsequent screens (Push/Replace/Pop) draw INSIDE this
// container instead of replacing the whole window content, used by
// screens.BuildShell to keep the header and button rows fixed: only the part
// below changes. Before the shell exists (wizard/unlock/bootstrap, full
// screens one after another) outlet is nil and Push/Replace/Pop replace the
// whole window. Resets the stack: SetOutlet always marks the start of a new
// navigation "area" (the shell); the preceding linear steps (language,
// identity, unlock, bootstrap...) must not remain reachable by going back far
// enough once inside the shell.
func (n *Navigator) SetOutlet(c *fyne.Container) {
	n.outlet = c
	n.stack = nil
}

// SetRootContent replaces the root content (under any active interface
// lock overlay, see ShowLockOverlay) without going through the
// Push/Replace/Pop stack, used by screens.BuildBootstrap to install the
// shell (fixed header+buttons) in place of a direct
// st.Win.SetContent(root) call, which would permanently bypass any future
// overlay.
func (n *Navigator) SetRootContent(o fyne.CanvasObject) {
	n.content.Objects = []fyne.CanvasObject{o}
	n.content.Refresh()
}

func (n *Navigator) show(o fyne.CanvasObject) {
	if n.outlet != nil {
		n.outlet.Objects = []fyne.CanvasObject{o}
		n.outlet.Refresh()
		return
	}
	n.SetRootContent(o)
}

// Push adds a new screen to the top of the stack and shows it.
func (n *Navigator) Push(build func() fyne.CanvasObject) {
	if n.activityHook != nil {
		n.activityHook()
	}
	n.stack = append(n.stack, build)
	n.show(build())
}

// Replace substitutes the current screen (same stack level), used for the
// wizard's linear steps, where going back makes no sense (e.g. after
// choosing the language, or after unlocking the keystore), and for moving
// from the wizard/unlock/bootstrap sequence into the actual shell.
func (n *Navigator) Replace(build func() fyne.CanvasObject) {
	if len(n.stack) == 0 {
		n.Push(build)
		return
	}
	if n.activityHook != nil {
		n.activityHook()
	}
	n.stack[len(n.stack)-1] = build
	n.show(build())
}

// Reset abandons the shell's outlet entirely (if present) and starts over
// from a fresh full-screen root, used by screens.doQuit (/quit) to return
// to the unlock screen exactly as before BuildBootstrap first called
// SetOutlet: without clearing outlet here, show() would keep drawing
// inside the now-torn-down shell container instead of on the whole window.
func (n *Navigator) Reset(build func() fyne.CanvasObject) {
	n.outlet = nil
	n.stack = nil
	n.Push(build)
}

// Pop returns to the previous screen in the stack: no-op (returns false)
// if it's the only one, so the caller (e.g. the physical Back key) can
// decide what to do when already at the stack's root (with the outlet
// active, the root is the first page opened in the shell).
func (n *Navigator) Pop() bool {
	if len(n.stack) <= 1 {
		return false
	}
	if n.activityHook != nil {
		n.activityHook()
	}
	n.stack = n.stack[:len(n.stack)-1]
	n.show(n.stack[len(n.stack)-1]())
	return true
}

// ShowLockOverlay replaces everything on screen with the lock screen o:
// the current screen leaves the drawn tree (nothing of it is visible or
// receives input) and, when win is a gated window (NewGatedWindow), the
// open dialogs and pop-ups are held back too, as are the ones opened
// while locked. The screen itself, rooms and network keep running. The
// focus is removed after the overlays are held back, so it is taken from
// the screen's own focused widget: a field leaving the drawn tree keeps
// the canvas focus otherwise and receives the keys typed while locked.
func (n *Navigator) ShowLockOverlay(o fyne.CanvasObject) {
	if n.gate != nil {
		n.gate.lock()
	}
	n.win.Canvas().Unfocus()
	n.root.Objects = []fyne.CanvasObject{o}
	n.root.Refresh()
}

// HideLockOverlay puts the current screen back and shows again the
// dialogs and pop-ups held back during the lock, in their order.
func (n *Navigator) HideLockOverlay() {
	n.root.Objects = []fyne.CanvasObject{n.content}
	n.root.Refresh()
	if n.gate != nil {
		n.gate.unlock()
	}
}
