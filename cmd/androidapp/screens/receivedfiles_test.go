package screens

import (
	"bytes"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"neutrino/internal/i18n"
)

type pickedSave struct {
	name string
	cb   func(fyne.URIWriteCloser, error)
}

// TestReceivedFilesKeptUntilSaved: a second file waits for the first one's
// save page instead of replacing it; cancelling keeps a file listed and
// opens the next; a file leaves the list only once written; Save on the
// Files page reopens a cancelled one; Discard drops and zeroes it.
func TestReceivedFilesKeptUntilSaved(t *testing.T) {
	h := newUIHarness(t)
	orig := pickFileToSave
	t.Cleanup(func() { pickFileToSave = orig })
	var picks []pickedSave
	pickFileToSave = func(name string, cb func(fyne.URIWriteCloser, error), _ fyne.Window) {
		picks = append(picks, pickedSave{name, cb})
	}
	write := func(p pickedSave) *bytes.Buffer {
		buf := &bytes.Buffer{}
		p.cb(memSave{buf: buf, uri: storage.NewFileURI("/sdcard/" + p.name), done: make(chan struct{})}, nil)
		settle()
		return buf
	}

	h.show(BuildFiles)
	h.ui(func() {
		receiveFile(h.st, "a.bin", "bob", []byte("AAAA"))
		receiveFile(h.st, "b.bin", "carol", []byte("BBBB"))
	})
	if len(picks) != 1 || picks[0].name != "a.bin" {
		t.Fatalf("save pages opened: %v, want only a.bin", picks)
	}

	picks[0].cb(nil, nil) // cancelled
	settle()
	if len(picks) != 2 || picks[1].name != "b.bin" || len(h.st.ReceivedFiles()) != 2 {
		t.Fatalf("after cancelling a.bin: pages %d, listed %d", len(picks), len(h.st.ReceivedFiles()))
	}

	if got := write(picks[1]).String(); got != "BBBB" {
		t.Fatalf("b.bin written %q", got)
	}
	if files := h.st.ReceivedFiles(); len(files) != 1 || files[0].Name != "a.bin" {
		t.Fatalf("after saving b.bin: %d listed", len(files))
	}
	if len(picks) != 2 {
		t.Fatal("a.bin was already offered once: no page must open by itself")
	}
	h.tap("<") // the "file saved" popup

	h.waitText("a.bin")
	h.tap(i18n.T("android.save"))
	if len(picks) != 3 || picks[2].name != "a.bin" {
		t.Fatalf("Save on the Files page: pages %d", len(picks))
	}
	picks[2].cb(nil, nil)
	settle()

	data := h.st.ReceivedFiles()[0].Data
	h.tap(i18n.T("android.discard"))
	if len(h.st.ReceivedFiles()) != 0 {
		t.Fatal("Discard: file still listed")
	}
	if string(data) != "\x00\x00\x00\x00" {
		t.Fatalf("discarded content not zeroed: %q", data)
	}
}

// TestFilesButtonIndicator: the File button carries the red indicator
// while a received file waits to be saved, and loses it once the list is
// empty.
func TestFilesButtonIndicator(t *testing.T) {
	h := newUIHarness(t)
	orig := pickFileToSave
	t.Cleanup(func() { pickFileToSave = orig })
	pickFileToSave = func(string, func(fyne.URIWriteCloser, error), fyne.Window) {}

	var root fyne.CanvasObject
	h.ui(func() { root, _ = BuildShell(h.app, h.st) })
	filesBtn := func() *widget.Button {
		var found *widget.Button
		var walk func(o fyne.CanvasObject)
		walk = func(o fyne.CanvasObject) {
			if b, ok := o.(*widget.Button); ok && strings.Contains(b.Text, i18n.T("android.files_title")) {
				found = b
			}
			if c, ok := o.(*fyne.Container); ok {
				for _, ch := range c.Objects {
					walk(ch)
				}
			}
		}
		walk(root)
		return found
	}
	icon := func() fyne.Resource {
		var r fyne.Resource
		h.ui(func() { r = filesBtn().Icon })
		return r
	}

	if icon() != nil {
		t.Fatal("indicator on with no file to save")
	}
	h.ui(func() { receiveFile(h.st, "a.bin", "bob", []byte("AAAA")) })
	settle()
	if icon() != netDotRed() {
		t.Fatal("no red indicator with a file to save")
	}
	h.st.DropReceivedFile(h.st.ReceivedFiles()[0].ID)
	settle()
	if icon() != nil {
		t.Fatal("indicator still on after the list emptied")
	}
}

// TestURIJumpButtons: on the Share page, with the identity block open,
// "Go to the end" scrolls down to the end of the URI and "Go to the
// start" back up to its start.
func TestURIJumpButtons(t *testing.T) {
	h := newUIHarness(t)
	ks := newTestState(t, "alice").KS
	h.st.KS = ks
	h.show(BuildShare)
	h.tap(i18n.T("android.contact_identity_toggle"))
	settle()
	var scroll *container.Scroll
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if s, ok := o.(*container.Scroll); ok && scroll == nil {
				scroll = s
			}
		}
	})
	if scroll == nil {
		t.Fatal("no page scroll")
	}
	h.tap(i18n.T("android.uri_go_end"))
	var down float32
	h.ui(func() { down = scroll.Offset.Y })
	if down <= 0 {
		t.Fatalf("Go to the end: offset %v, want scrolled down", down)
	}
	h.tap(i18n.T("android.uri_go_start"))
	var up float32
	h.ui(func() { up = scroll.Offset.Y })
	if up >= down {
		t.Fatalf("Go to the start: offset %v, want above %v", up, down)
	}
}
