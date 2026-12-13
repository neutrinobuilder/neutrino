//go:build !race

package screens

import (
	"bytes"
	"crypto/rand"
	"image"
	"testing"
	"time"

	"fyne.io/fyne/v2/canvas"

	"neutrino/internal/i18n"
	"neutrino/internal/qroptical"
	"neutrino/internal/qrscan"
)

// readQRFrames decodes the frames the QR send page shows, as the camera
// of the receiving device would, until the receiver has the whole file.
// Every frame is verified to decode when it is built: one that does not is
// a failure.
func readQRFrames(h *uiHarness) *qroptical.Receiver {
	h.t.Helper()
	recv := qroptical.NewReceiver()
	var last image.Image
	deadline := time.Now().Add(60 * time.Second)
	for !recv.Done() {
		if time.Now().After(deadline) {
			h.t.Fatalf("the QR frames never completed the file; labels: %q", h.texts())
		}
		var img image.Image
		h.ui(func() {
			for _, o := range h.objectsOnUI() {
				if ci, ok := o.(*canvas.Image); ok {
					img = ci.Image
				}
			}
		})
		if img == nil || img == last || img.Bounds().Dx() < 2 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		last = img
		text, err := qrscan.DecodeQRFromImage(img)
		if err != nil {
			h.t.Fatalf("a shown frame does not decode: %v", err)
		}
		recv.AddFrameText(text)
	}
	return recv
}

// TestQRSendThenReceive: a file chosen on the QR send page is shown as
// encrypted animated QR codes; the frames read back and opened with the
// same password give the file to save, a wrong password is refused.
func TestQRSendThenReceive(t *testing.T) {
	h := newSessionHarness(t)
	data := make([]byte, 1000)
	rand.Read(data)
	saved := stubFilePickers(t, data)

	h.show(BuildQRSend)
	h.tap(i18n.T("android.qr_send_start"))
	if !h.hasText(i18n.T("android.err_qr_send_no_file")) {
		t.Fatal("start without a file: missing error")
	}
	h.tap(i18n.T("android.qr_send_pick_file"))
	h.set(i18n.T("android.qr_send_password_placeholder"), "qr-pwd")
	h.set(i18n.T("android.qr_send_password_confirm_placeholder"), "other")
	h.tap(i18n.T("android.qr_send_start"))
	if !h.hasText(i18n.T("android.err_password_mismatch")) {
		t.Fatal("mismatched passwords: missing error")
	}
	h.set(i18n.T("android.qr_send_password_confirm_placeholder"), "qr-pwd")
	h.tap(i18n.T("android.qr_send_start"))

	recv := readQRFrames(h)
	h.tap("<")

	h.ui(func() { finishQRReceive(h.st, recv, "wrong", nil) })
	h.waitText(i18n.T("android.err_qr_receive_decrypt"))
	if saved.Len() != 0 {
		t.Fatal("a wrong password wrote a file")
	}
	h.tap("<")

	h.ui(func() { finishQRReceive(h.st, recv, "qr-pwd", nil) })
	h.tap(i18n.T("tui.recv_file_save"))
	if !bytes.Equal(saved.Bytes(), data) {
		t.Fatalf("received %d bytes, want the %d sent", saved.Len(), len(data))
	}
}

// TestQRReceivePage: no password, an error; with a password the scan
// starts and, with no camera (outside Android), ends as incomplete.
func TestQRReceivePage(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildQRReceive)
	h.tap(i18n.T("android.qr_receive_start"))
	if !h.hasText(i18n.T("android.err_qr_receive_no_password")) {
		t.Fatal("start without a password: missing error")
	}
	h.set(i18n.T("android.qr_receive_password_placeholder"), "qr-pwd")
	h.tap(i18n.T("android.qr_receive_start"))
	h.waitText(i18n.T("android.err_qr_receive_incomplete"))
}
