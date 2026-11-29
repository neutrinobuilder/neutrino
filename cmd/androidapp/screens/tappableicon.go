package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

// tappableIcon is a widget.Icon that responds to taps: widget.Icon alone
// does not implement fyne.Tappable. Not a widget.Button: Fyne recolors a
// button's icon by Importance and state, while this icon keeps its own
// color.
type tappableIcon struct {
	widget.BaseWidget
	icon  *widget.Icon
	onTap func()
}

func newTappableIcon(res fyne.Resource, onTap func()) *tappableIcon {
	t := &tappableIcon{icon: widget.NewIcon(res), onTap: onTap}
	t.ExtendBaseWidget(t)
	return t
}

func (t *tappableIcon) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(t.icon)
}

func (t *tappableIcon) Tapped(_ *fyne.PointEvent) {
	if t.onTap != nil {
		t.onTap()
	}
}

// SetResource replaces the underlying icon, for the live update of the
// status dots (contactDotResources/dotUpdaters).
func (t *tappableIcon) SetResource(res fyne.Resource) {
	t.icon.SetResource(res)
}

// tappableBox makes any composite CanvasObject tappable (e.g. an HBox of
// dot and name). Not a widget.Button: its single Importance would recolor
// the icon too, while here dot and name each keep their own color
// (connectivity and trust). Used by room_tab.go: a tappable member row
// shows /cnt-info for the contact.
type tappableBox struct {
	widget.BaseWidget
	content fyne.CanvasObject
	onTap   func()
}

func newTappableBox(content fyne.CanvasObject, onTap func()) *tappableBox {
	t := &tappableBox{content: content, onTap: onTap}
	t.ExtendBaseWidget(t)
	return t
}

func (t *tappableBox) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(t.content)
}

func (t *tappableBox) Tapped(_ *fyne.PointEvent) {
	if t.onTap != nil {
		t.onTap()
	}
}
