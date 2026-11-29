package screens

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// wb ("wrap button") splits label over several lines with "\n" when it is
// wider than the window: widget.Button has no automatic wrapping (no
// Wrapping field, MinSize() is always that of a single line of text), but
// its internal RichText honors explicit "\n". It takes a fyne.Window (not
// *appstate.State) so it can be used where only the window is in scope
// (e.g. helpdialog.go). The text is measured bold because a
// widget.Button's text always is (RichTextStyleStrong).
// maxWidthFraction leaves room for the border (bordered(), StrokeWidth
// 1.5) and the button's inner padding: pixel precision is not needed, only
// no visible overflow.
func wb(win fyne.Window, label string) string {
	return wbReserve(win, label, 0)
}

// wbReserve is wb for a button sharing its row with other widgets:
// reserve is the width they take, subtracted from the room the label
// can use.
func wbReserve(win fyne.Window, label string, reserve float32) string {
	if win == nil {
		return label
	}
	canvas := win.Canvas()
	if canvas == nil {
		return label
	}
	const maxWidthFraction = 0.82
	maxWidth := canvas.Size().Width*maxWidthFraction - reserve
	if maxWidth <= 0 {
		return label
	}
	style := fyne.TextStyle{Bold: true}
	textSize := theme.TextSize()
	if fyne.MeasureText(label, textSize, style).Width <= maxWidth {
		return label
	}
	words := strings.Fields(label)
	if len(words) <= 1 {
		return label
	}
	var lines []string
	cur := words[0]
	for _, w := range words[1:] {
		candidate := cur + " " + w
		if fyne.MeasureText(candidate, textSize, style).Width > maxWidth {
			lines = append(lines, cur)
			cur = w
			continue
		}
		cur = candidate
	}
	lines = append(lines, cur)
	return strings.Join(lines, "\n")
}

// wbBtn creates a button with wb already applied, for buttons built and
// used inline.
func wbBtn(win fyne.Window, label string, onTapped func()) *widget.Button {
	return widget.NewButton(wb(win, label), onTapped)
}
