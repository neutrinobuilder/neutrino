package screens

import (
	"testing"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// TestAnimatedQRLeavesTheScreen: an animated QR shown follows
// qr_fountain_display_timeout and is taken off the screen when it
// expires, as on desktop.
func TestAnimatedQRLeavesTheScreen(t *testing.T) {
	h := newSessionHarness(t)
	h.st.Config.QRFountainDisplayTimeout = "300ms"
	h.st.Config.QRFrameDelay = "50ms"
	h.show(func(a fyne.App, st *appstate.State) fyne.CanvasObject {
		return buildQRSendAnimationRaw(a, st, "QR", []byte("hello, animated QR"))
	})
	h.waitText(i18n.T("android.qr_send_expired"))
}
