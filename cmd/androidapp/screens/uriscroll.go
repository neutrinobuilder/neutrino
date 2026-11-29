package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// uriJumpButtons returns the "Go to the end" button, placed above a long
// identity URI, and the "Go to the start" one, placed below it: each
// scrolls the page so the other one is in view. page is filled by the
// caller once the page's Scroll exists.
func uriJumpButtons(st *appstate.State, page **container.Scroll) (toEnd, toStart *widget.Button) {
	toEnd = widget.NewButton(wb(st.Win, i18n.T("android.uri_go_end")), nil)
	toStart = widget.NewButton(wb(st.Win, i18n.T("android.uri_go_start")), nil)
	toEnd.OnTapped = func() { scrollToShow(*page, toStart, true) }
	toStart.OnTapped = func() { scrollToShow(*page, toEnd, false) }
	return toEnd, toStart
}

// scrollToShow scrolls s so obj is in view, at the bottom edge of the
// visible area if atBottom, at the top edge otherwise.
func scrollToShow(s *container.Scroll, obj fyne.CanvasObject, atBottom bool) {
	if s == nil || s.Content == nil {
		return
	}
	// The content may have grown (the URI block just opened) without the
	// Scroll laying it out again yet: ScrollToOffset would clamp the
	// offset against the old size.
	s.Refresh()
	drv := fyne.CurrentApp().Driver()
	y := drv.AbsolutePositionForObject(obj).Y - drv.AbsolutePositionForObject(s.Content).Y
	if atBottom {
		y += obj.Size().Height - s.Size().Height
	}
	maxY := s.Content.MinSize().Height - s.Size().Height
	if y > maxY {
		y = maxY
	}
	if y < 0 {
		y = 0
	}
	s.ScrollToOffset(fyne.NewPos(s.Offset.X, y))
}
