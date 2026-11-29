package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// newWrappingCheck wraps check (created by the caller with an empty text,
// box only) with a separate Label beside it that wraps
// (fyne.TextWrapWord). Fyne's widget.Check draws its Text with an internal
// canvas.Text, always on one line (no Wrapping field, "\n" ignored): a
// long text would widen it past the screen and make the whole page
// overflow horizontally. The whole row stays tappable to toggle the state,
// not only the box: the Label alone is not tappable.
func newWrappingCheck(label string, check *widget.Check) fyne.CanvasObject {
	l := widget.NewLabel(label)
	l.Wrapping = fyne.TextWrapWord
	row := container.NewBorder(nil, nil, check, nil, l)
	return newTappableBox(row, func() {
		if check.Disabled() {
			return
		}
		check.SetChecked(!check.Checked)
	})
}
