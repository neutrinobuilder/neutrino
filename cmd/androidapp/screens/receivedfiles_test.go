package screens

import (
	"bytes"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/chat"
	"neutrino/internal/i18n"
)

type pickedSave struct {
	name string
	cb   func(fyne.URIWriteCloser, error)
}

// TestReceivedFileMandatoryQuestion: every received file opens, one at a
// time and in order of arrival, the question save or cancel; Cancel
// discards and zeroes it; a cancelled save page brings the question back;
// a file leaves only once written; an offer arrived meanwhile is held and
// shown once every file has its answer.
func TestReceivedFileMandatoryQuestion(t *testing.T) {
	h := newUIHarness(t)
	orig := pickFileToSave
	t.Cleanup(func() { pickFileToSave = orig })
	var picks []pickedSave
	pickFileToSave = func(name string, cb func(fyne.URIWriteCloser, error), _ fyne.Window) {
		picks = append(picks, pickedSave{name, cb})
	}
	room := &chat.RoomState{}
	offer := &chat.IncomingTransfer{TransferID: "t1", FileName: "c.bin", FromUser: "dave"}

	h.ui(func() {
		receiveFile(h.st, "a.bin", "bob", []byte("AAAA"))
		receiveFile(h.st, "b.bin", "carol", []byte("BBBB"))
		offerIncomingFile(h.st, room, offer)
	})
	h.waitText("a.bin")
	if h.hasText("c.bin") {
		t.Fatal("offer shown while a received file waits for its answer")
	}
	data := h.st.ReceivedFiles()[0].Data
	h.tap(i18n.T("tui.recv_file_cancel"))
	if files := h.st.ReceivedFiles(); len(files) != 1 || files[0].Name != "b.bin" || string(data) != "\x00\x00\x00\x00" {
		t.Fatalf("Cancel: %d listed, content %q", len(files), data)
	}

	h.waitText("b.bin")
	h.tap(i18n.T("tui.recv_file_save"))
	if len(picks) != 1 || picks[0].name != "b.bin" {
		t.Fatalf("Save: pages %v", picks)
	}
	h.ui(func() { picks[0].cb(nil, nil) }) // save page cancelled
	settle()
	h.waitText("b.bin")
	h.tap(i18n.T("tui.recv_file_save"))
	if len(picks) != 2 {
		t.Fatalf("Save again: pages %d", len(picks))
	}
	buf := &bytes.Buffer{}
	picks[1].cb(memSave{buf: buf, uri: storage.NewFileURI("/sdcard/b.bin"), done: make(chan struct{})}, nil)
	settle()
	if buf.String() != "BBBB" || len(h.st.ReceivedFiles()) != 0 {
		t.Fatalf("b.bin written %q, %d listed", buf.String(), len(h.st.ReceivedFiles()))
	}
	h.waitText("c.bin")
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
