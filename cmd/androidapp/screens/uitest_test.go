//go:build !race

// The tests driving real pages (uiHarness) are excluded from -race runs:
// the test itself polls application state (st.KS, st.MyAddr, room lines)
// that the background goroutines write without the UI thread. Every
// widget access, fyne.Do and the test's own taps and reads, runs on a
// single UI goroutine (serialDriver), as on a device.

package screens

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
)

// uiQueue feeds the single UI goroutine: fyne.Do from the pages and every
// harness action go through it, never touching widgets from two
// goroutines at once (the Fyne test driver alone runs fyne.Do inline on
// the calling goroutine).
var (
	uiQueue    = make(chan func(), 1<<16)
	uiLoopOnce sync.Once
	uiGID      uint64
)

func goroutineID() uint64 {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	buf = bytes.TrimPrefix(buf, []byte("goroutine "))
	id, _ := strconv.ParseUint(string(buf[:bytes.IndexByte(buf, ' ')]), 10, 64)
	return id
}

func startUILoop() {
	uiLoopOnce.Do(func() {
		ready := make(chan struct{})
		go func() {
			uiGID = goroutineID()
			close(ready)
			for f := range uiQueue {
				f()
			}
		}()
		<-ready
	})
}

// onUI runs f on the UI goroutine and waits for it; inline when already
// there.
func onUI(f func()) {
	if goroutineID() == uiGID {
		f()
		return
	}
	done := make(chan struct{})
	uiQueue <- func() { defer close(done); f() }
	<-done
}

// serialDriver is the Fyne test driver with fyne.Do/DoAndWait routed to
// the UI goroutine.
type serialDriver struct{ fyne.Driver }

func (d serialDriver) DoFromGoroutine(f func(), wait bool) {
	if goroutineID() == uiGID {
		f()
		return
	}
	if wait {
		onUI(f)
		return
	}
	uiQueue <- f
}

type serialApp struct{ fyne.App }

func (a serialApp) Driver() fyne.Driver { return serialDriver{a.App.Driver()} }

// uiHarness drives the real pages of this package headlessly: a Fyne test
// app and window, the same gated window and Navigator main.go builds, a
// keystore path in a temporary directory.
type uiHarness struct {
	t   *testing.T
	app fyne.App
	win fyne.Window
	st  *appstate.State
}

func newUIHarness(t *testing.T) *uiHarness {
	t.Helper()
	startUILoop()
	// Registered first, so it runs last: the plain test app NewTempApp's
	// cleanup installs keeps fyne.Do on the UI goroutine for the
	// background goroutines a test leaves behind.
	t.Cleanup(func() {
		if _, ok := fyne.CurrentApp().(serialApp); !ok {
			fyne.SetCurrentApp(serialApp{fyne.CurrentApp()})
		}
	})
	var a fyne.App = serialApp{test.NewTempApp(t)}
	fyne.SetCurrentApp(a)
	var w fyne.Window
	onUI(func() {
		w = appstate.NewGatedWindow(a.NewWindow("Neutrino"))
		w.Resize(DefaultWindowSize)
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st := &appstate.State{Win: w, Ctx: ctx, Cancel: cancel, Progress: chat.NewProgressRegistry()}
	onUI(func() { st.Nav = appstate.NewNavigator(w) })
	st.KsPath = filepath.Join(t.TempDir(), "keystore")
	// The same lock hook main.go installs.
	st.SetOnLockChanged(func(locked bool) {
		st.RunOnceStarted(func() {
			if locked {
				st.Nav.ShowLockOverlay(BuildLockScreen(a, st))
				return
			}
			st.Nav.HideLockOverlay()
		})
	})
	st.MarkAppStarted()
	return &uiHarness{t: t, app: a, win: w, st: st}
}

// ui runs f on the UI goroutine, for a test touching widgets or
// navigation directly.
func (h *uiHarness) ui(f func()) { onUI(f) }

// show pushes a page built by build, as main.go does for the first one.
func (h *uiHarness) show(build func(fyne.App, *appstate.State) fyne.CanvasObject) {
	onUI(func() { h.st.Nav.Push(func() fyne.CanvasObject { return build(h.app, h.st) }) })
}

// objects returns every visible object of the topmost dialog, or of the
// page when no dialog is open, depth first.
func (h *uiHarness) objects() []fyne.CanvasObject {
	var out []fyne.CanvasObject
	onUI(func() { out = h.objectsOnUI() })
	return out
}

func (h *uiHarness) objectsOnUI() []fyne.CanvasObject {
	var out []fyne.CanvasObject
	var walk func(o fyne.CanvasObject)
	walk = func(o fyne.CanvasObject) {
		if o == nil || !o.Visible() {
			return
		}
		out = append(out, o)
		switch v := o.(type) {
		case *fyne.Container:
			for _, c := range v.Objects {
				walk(c)
			}
		case *container.Scroll:
			walk(v.Content)
		case *widget.Button, *touchActionButton, *widget.Label, *autoHideLabel, *widget.Entry, *widget.Check, *widget.ProgressBar:
		case fyne.Widget:
			for _, c := range test.WidgetRenderer(v).Objects() {
				walk(c)
			}
		}
	}
	if top := h.win.Canvas().Overlays().Top(); top != nil {
		walk(top)
	} else {
		walk(h.win.Content())
	}
	return out
}

// dialogOpen reports whether a dialog or pop-up is shown over the page.
func (h *uiHarness) dialogOpen() bool {
	open := false
	onUI(func() { open = h.win.Canvas().Overlays().Top() != nil })
	return open
}

func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// labelOf returns the text of a label of any of the types the pages use.
func labelOf(o fyne.CanvasObject) (string, bool) {
	switch l := o.(type) {
	case *widget.Label:
		return l.Text, true
	case *autoHideLabel:
		return l.Text, true
	}
	return "", false
}

// buttonOf returns the button behind o, for both button types the pages
// use.
func buttonOf(o fyne.CanvasObject) (*widget.Button, fyne.Tappable, bool) {
	switch b := o.(type) {
	case *widget.Button:
		return b, b, true
	case *touchActionButton:
		return &b.Button, b, true
	}
	return nil, nil, false
}

// button finds the visible button whose text, or the label drawn over it
// (leadingButton), contains text.
func (h *uiHarness) button(text string) fyne.Tappable {
	h.t.Helper()
	var found fyne.Tappable
	onUI(func() { found = h.buttonOnUI(text) })
	if found == nil {
		h.t.Fatalf("no enabled button %q on the page; labels: %q", text, h.texts())
	}
	return found
}

func (h *uiHarness) buttonOnUI(text string) fyne.Tappable {
	objs := h.objectsOnUI()
	for i, o := range objs {
		b, tp, ok := buttonOf(o)
		if !ok || b.Disabled() {
			continue
		}
		if strings.Contains(flat(b.Text), text) {
			return tp
		}
		if b.Text == "" {
			for _, near := range objs[max(0, i-3):min(len(objs), i+4)] {
				if lt, ok := labelOf(near); ok && strings.Contains(flat(lt), text) {
					return tp
				}
			}
		}
	}
	return nil
}

func (h *uiHarness) hasButton(text string) bool {
	has := false
	onUI(func() {
		for _, o := range h.objectsOnUI() {
			if b, _, ok := buttonOf(o); ok && strings.Contains(flat(b.Text), text) {
				has = true
			}
		}
	})
	return has
}

// tap taps the button with the given text.
func (h *uiHarness) tap(text string) {
	h.t.Helper()
	// The answers of a question that opened by itself show after a moment.
	var b fyne.Tappable
	for deadline := time.Now().Add(uiWait); ; time.Sleep(20 * time.Millisecond) {
		onUI(func() { b = h.buttonOnUI(text) })
		if b != nil || time.Now().After(deadline) {
			break
		}
	}
	if b == nil {
		b = h.button(text)
	}
	onUI(func() { test.Tap(b) })
}

// tapExact taps the enabled button whose text is exactly text, for a
// label that another button's text or a nearby label also contains.
func (h *uiHarness) tapExact(text string) {
	h.t.Helper()
	var b fyne.Tappable
	for deadline := time.Now().Add(uiWait); ; time.Sleep(20 * time.Millisecond) {
		onUI(func() {
			for _, o := range h.objectsOnUI() {
				if bt, tp, ok := buttonOf(o); ok && !bt.Disabled() && flat(bt.Text) == flat(text) {
					b = tp
					return
				}
			}
		})
		if b != nil {
			break
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("no button %q; labels: %q", text, h.texts())
		}
	}
	onUI(func() { test.Tap(b) })
}

// tapObj taps a tappable object found by the test itself.
func (h *uiHarness) tapObj(o fyne.Tappable) { onUI(func() { test.Tap(o) }) }

// entry finds the visible entry with the given placeholder.
func (h *uiHarness) entry(placeholder string) *widget.Entry {
	h.t.Helper()
	es := h.entries(placeholder)
	if len(es) == 0 {
		h.t.Fatalf("no entry with placeholder %q; labels: %q", placeholder, h.texts())
	}
	return es[0]
}

// entries returns the visible entries with the given placeholder, in page
// order (password and confirmation fields can share one).
func (h *uiHarness) entries(placeholder string) []*widget.Entry {
	var out []*widget.Entry
	onUI(func() {
		for _, o := range h.objectsOnUI() {
			if e, ok := o.(*widget.Entry); ok && e.PlaceHolder == placeholder {
				out = append(out, e)
			}
		}
	})
	return out
}

func (h *uiHarness) set(placeholder, text string) {
	h.t.Helper()
	h.setEntry(h.entry(placeholder), text)
}

// setEntry types text into an entry the test already found.
func (h *uiHarness) setEntry(e *widget.Entry, text string) { onUI(func() { e.SetText(text) }) }

// entryText reads an entry's text.
func (h *uiHarness) entryText(e *widget.Entry) string {
	var s string
	onUI(func() { s = e.Text })
	return s
}

// texts returns the text of every visible label, for assertions and
// failure messages.
func (h *uiHarness) texts() []string {
	var out []string
	onUI(func() {
		for _, o := range h.objectsOnUI() {
			if lt, ok := labelOf(o); ok && lt != "" {
				out = append(out, flat(lt))
			}
		}
	})
	return out
}

func (h *uiHarness) hasText(s string) bool {
	for _, t := range h.texts() {
		if strings.Contains(t, flat(s)) {
			return true
		}
	}
	return false
}

// uiWait bounds waitText/waitButton; the e2e scenarios on a real network
// raise it (selectE2ENet), where a popup may depend on a knock still
// crossing Tor or I2P.
var uiWait = 60 * time.Second

// waitText waits until a label containing s is visible: pages run slow
// work (Argon2id, keystore writes) in a goroutine and update through
// fyne.Do.
func (h *uiHarness) waitText(s string) {
	h.t.Helper()
	deadline := time.Now().Add(uiWait)
	for !h.hasText(s) {
		if time.Now().After(deadline) {
			h.t.Fatalf("text %q never appeared; labels: %q", s, h.texts())
		}
		time.Sleep(20 * time.Millisecond)
	}
	settle()
}

// settle lets the UI goroutine drain what the last action queued.
func settle() { onUI(func() {}) }

func (h *uiHarness) waitButton(text string) {
	h.t.Helper()
	deadline := time.Now().Add(uiWait)
	for !h.hasButton(text) {
		if time.Now().After(deadline) {
			h.t.Fatalf("button %q never appeared; labels: %q", text, h.texts())
		}
		time.Sleep(20 * time.Millisecond)
	}
	settle()
}

type (
	fyneApp   = fyne.App
	appStateT = appstate.State
	fyneObj   = fyne.CanvasObject
)

// memFile stands in for the system file pickers: a file to send read from
// memory, a save target written to memory.
type memFile struct {
	*bytes.Reader
	uri fyne.URI
}

func (m memFile) Close() error  { return nil }
func (m memFile) URI() fyne.URI { return m.uri }

type memSave struct {
	buf  *bytes.Buffer
	uri  fyne.URI
	done chan struct{}
}

func (m memSave) Write(p []byte) (int, error) { return m.buf.Write(p) }
func (m memSave) Close() error                { close(m.done); return nil }
func (m memSave) URI() fyne.URI               { return m.uri }

// stubFilePickers replaces the system file pickers for one test: open
// returns data, save captures what the page writes.
func stubFilePickers(t *testing.T, data []byte) *bytes.Buffer {
	t.Helper()
	origOpen, origSave := pickFileToOpen, pickFileToSave
	t.Cleanup(func() { pickFileToOpen, pickFileToSave = origOpen, origSave })
	saved := &bytes.Buffer{}
	pickFileToOpen = func(cb func(fyne.URIReadCloser, error), _ fyne.Window) {
		cb(memFile{bytes.NewReader(data), storage.NewFileURI("/sdcard/in.bin")}, nil)
	}
	pickFileToSave = func(name string, cb func(fyne.URIWriteCloser, error), _ fyne.Window) {
		cb(memSave{buf: saved, uri: storage.NewFileURI("/sdcard/" + name), done: make(chan struct{})}, nil)
	}
	return saved
}
