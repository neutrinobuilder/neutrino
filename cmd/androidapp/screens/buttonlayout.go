package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// hug makes a button take only the width of its label instead of
// stretching to fill its container. VBox/Grid/Border always stretch their
// direct children to full width (layout/boxlayout.go: "each item is full
// width", same for the center of a Border); HBoxLayout never stretches its
// children past their MinSize, so a button in a single-child HBox stays
// anchored to the left.
//
// Use it where the button is COMPOSED into the outer container
// (VBox/Grid/Border), never to replace the *widget.Button variable itself:
// many files still use it after creation (enable/disable, change text,
// wireTap in shell.go...).
func hug(btn *widget.Button) fyne.CanvasObject {
	return container.NewHBox(bordered(btn))
}

// bordered draws a visible outline around the button, so a button sized
// to its label (hug()) does not read as clickable text. themedBorder is
// drawn ABOVE the button (container.NewStack: the last child is drawn
// last), transparent fill and stroke only: a CanvasObject that does not
// implement Tappable does not take the tap, which still reaches the Button
// below.
func bordered(btn *widget.Button) fyne.CanvasObject {
	return container.NewStack(btn, newThemedBorder())
}

// themedBorder is a canvas.Rectangle (transparent fill, stroke only)
// wrapped in a widget. A bare canvas.Rectangle computes its color once
// (th.Color(ColorNameInputBorder, variant) at construction) and never
// updates it, so after a theme change (theme_settings.go: ApplyTheme)
// buttons built once at start (the shell's navRow) would keep the old
// theme's color. A fyne.Widget gets an automatic Refresh() from the driver
// at every theme change, and the renderer's Refresh() reads th.Color again,
// so the stroke always follows the active theme without a global listener
// or a registry of rectangles.
type themedBorder struct {
	widget.BaseWidget
	rect *canvas.Rectangle
}

func newThemedBorder() *themedBorder {
	b := &themedBorder{rect: canvas.NewRectangle(nil)}
	b.rect.StrokeWidth = 1.5
	b.ExtendBaseWidget(b)
	return b
}

func (b *themedBorder) CreateRenderer() fyne.WidgetRenderer {
	r := &themedBorderRenderer{border: b}
	r.Refresh()
	return r
}

type themedBorderRenderer struct {
	border *themedBorder
}

func (r *themedBorderRenderer) Layout(size fyne.Size) {
	r.border.rect.Resize(size)
}

func (r *themedBorderRenderer) MinSize() fyne.Size {
	return fyne.NewSize(0, 0)
}

// Refresh reads the border color from the CURRENT theme; the Fyne driver
// calls it at every theme change. theme.ColorNameInputBorder is the same
// token Fyne uses for the border of an Entry.
func (r *themedBorderRenderer) Refresh() {
	th := fyne.CurrentApp().Settings().Theme()
	variant := fyne.CurrentApp().Settings().ThemeVariant()
	r.border.rect.StrokeColor = th.Color(theme.ColorNameInputBorder, variant)
	r.border.rect.CornerRadius = th.Size(theme.SizeNameButtonRadius)
	r.border.rect.Refresh()
}

func (r *themedBorderRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{r.border.rect}
}

func (r *themedBorderRenderer) Destroy() {}

// leadingButton draws text over btn as a left-aligned label: widget.Button
// centers every line of a multi-line text, so the lines of a long label
// split by wb would not start at the same edge. btn keeps an empty text
// and receives the taps (the label is not tappable). The result is
// already bordered, like bordered(btn).
func leadingButton(btn *widget.Button, text string) fyne.CanvasObject {
	btn.SetText("")
	l := widget.NewLabel(text)
	l.TextStyle = fyne.TextStyle{Bold: true}
	return container.NewStack(btn, l, newThemedBorder())
}

// autoHideLabel is a label that takes no room in its container while its
// text is empty, so an error or status line with nothing to say leaves no
// gap in the page.
type autoHideLabel struct {
	widget.Label
}

func newAutoHideLabel() *autoHideLabel {
	l := &autoHideLabel{}
	l.ExtendBaseWidget(l)
	l.Hide()
	return l
}

// SetText sets the text and hides the label when it is empty.
func (l *autoHideLabel) SetText(text string) {
	l.Label.SetText(text)
	if text == "" {
		l.Hide()
	} else {
		l.Show()
	}
}
