package screens

import (
	"testing"
	"time"

	"neutrino/internal/i18n"
)

// TestAutoAskAnswersAfterBlock: the answers of a question that opened by
// itself are not on screen for the first moment, so a touch already on
// its way cannot answer it; they show once the block is over.
func TestAutoAskAnswersAfterBlock(t *testing.T) {
	h := newUIHarness(t)
	h.ui(func() { receiveFile(h.st, "a.bin", "bob", []byte("AAAA")) })
	h.waitText("a.bin")
	opened := time.Now()
	if h.hasButton(i18n.T("tui.recv_file_save")) || h.hasButton(i18n.T("tui.recv_file_cancel")) {
		t.Fatal("answers on screen right after the question opened")
	}
	h.waitButton(i18n.T("tui.recv_file_cancel"))
	if waited := time.Since(opened); waited < autoAskBlock/2 {
		t.Fatalf("answers shown after %v", waited)
	}
	h.tap(i18n.T("tui.recv_file_cancel"))
	if n := len(h.st.ReceivedFiles()); n != 0 {
		t.Fatalf("%d files still listed", n)
	}
}

// TestAutoAskTouchRestartsBlock: a touch on a question during its block
// answers nothing and counts the block again from that touch.
func TestAutoAskTouchRestartsBlock(t *testing.T) {
	h := newUIHarness(t)
	h.ui(func() { receiveFile(h.st, "a.bin", "bob", []byte("AAAA")) })
	h.waitText("a.bin")
	var veil *blockVeil
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if v, ok := o.(*blockVeil); ok {
				veil = v
			}
		}
	})
	if veil == nil {
		t.Fatal("no veil over the question during the block")
	}
	time.Sleep(autoAskBlock * 7 / 10)
	touched := time.Now()
	h.tapObj(veil)
	h.waitButton(i18n.T("tui.recv_file_cancel"))
	if waited := time.Since(touched); waited < autoAskBlock*7/10 {
		t.Fatalf("answers shown %v after the touch", waited)
	}
	if n := len(h.st.ReceivedFiles()); n != 1 {
		t.Fatalf("the touch answered the question: %d files listed", n)
	}
}
