package screens

import (
	"image"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/widget"

	qrcode "github.com/skip2/go-qrcode"

	"neutrino/internal/qrscan"
)

// qrImage builds a QR canvas from a string, or a label with the raw text
// as a fallback if generation fails.
func qrImage(content string) fyne.CanvasObject {
	return qrImageSized(content, 256)
}

// qrImageSized is qrImage with an explicit size (pixels, side of the
// square): share.go uses twice the default size of the other callers.
func qrImageSized(content string, size int) fyne.CanvasObject {
	// Verified encoding: a QR whose own render doesn't decode is replaced
	// by a larger version of the same content.
	q, err := qrscan.EncodeVerified(content, qrcode.Medium)
	if err != nil {
		fallback := widget.NewLabel(content)
		// content is often a single token without spaces (URI, base64 blob):
		// without wrapping the fallback would be as wide as the whole content.
		fallback.Wrapping = fyne.TextWrapBreak
		return fallback
	}
	var img image.Image = q.Image(size)
	imgObj := canvas.NewImageFromImage(img)
	imgObj.FillMode = canvas.ImageFillOriginal
	return imgObj
}
