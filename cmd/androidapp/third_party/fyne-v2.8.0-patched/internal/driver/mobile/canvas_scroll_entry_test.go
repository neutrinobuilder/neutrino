//go:build ci || no_glfw || android || ios || mobile

package mobile

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// entryPage puts entry at the top of a vertical scroll taller than the
// canvas.
func entryPage(entry *widget.Entry) (*canvas, *container.Scroll) {
	c := newCanvas(fyne.CurrentDevice()).(*canvas)
	box := container.NewVBox(entry)
	for range 30 {
		box.Add(widget.NewLabel("row"))
	}
	scroll := container.NewVScroll(box)
	c.SetContent(scroll)
	c.Resize(fyne.NewSize(200, 300))
	return c, scroll
}

// A vertical drag that starts on a text field without focus scrolls the
// page and never gives the field the focus (no keyboard).
func Test_canvas_VerticalDragOnEntryScrolls(t *testing.T) {
	entry := widget.NewEntry()
	c, scroll := entryPage(entry)
	var got fyne.Draggable
	drag := func(wid fyne.Draggable, ev *fyne.DragEvent) {
		got = wid
		wid.Dragged(ev)
	}
	c.tapDown(fyne.NewPos(50, 15), 0)
	if c.Focused() != nil {
		t.Fatal("the entry took the focus as the touch went down")
	}
	c.tapMove(fyne.NewPos(50, 5), 0, drag)
	if got != any(scroll) {
		t.Fatalf("drag went to %T, want the scroll", got)
	}
	c.tapUp(fyne.NewPos(50, 5), 0, nil, nil, nil, drag)
	if c.Focused() != nil {
		t.Fatal("the entry took the focus after a drag")
	}
}

// A vertical drag that starts on the focused single-line field scrolls
// the page and leaves the field focused; on a focused multi-line field
// it still goes to the field.
func Test_canvas_VerticalDragOnFocusedEntry(t *testing.T) {
	for _, multi := range []bool{false, true} {
		entry := widget.NewEntry()
		entry.MultiLine = multi
		c, scroll := entryPage(entry)
		c.Focus(entry)
		var got fyne.Draggable
		drag := func(wid fyne.Draggable, ev *fyne.DragEvent) {
			got = wid
			wid.Dragged(ev)
		}
		c.tapDown(fyne.NewPos(50, 15), 0)
		c.tapMove(fyne.NewPos(50, 5), 0, drag)
		if multi {
			if got == any(scroll) || got == nil {
				t.Errorf("multi-line: drag went to %T, want the entry", got)
			}
			continue
		}
		if got != any(scroll) {
			t.Errorf("single-line: drag went to %T, want the scroll", got)
		}
		if c.Focused() != any(entry) {
			t.Error("single-line: the focused entry lost the focus")
		}
	}
}

// fieldWithScroll takes the focus and holds a scroll in both directions
// whose content is taller than itself, as a text field does on a device.
type fieldWithScroll struct {
	widget.BaseWidget
	scroll *container.Scroll
}

func newFieldWithScroll() *fieldWithScroll {
	f := &fieldWithScroll{scroll: container.NewScroll(container.NewGridWrap(fyne.NewSize(100, 80), widget.NewLabel("field")))}
	f.ExtendBaseWidget(f)
	return f
}

func (f *fieldWithScroll) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(f.scroll)
}
func (f *fieldWithScroll) FocusGained()            {}
func (f *fieldWithScroll) FocusLost()              {}
func (f *fieldWithScroll) TypedRune(rune)          {}
func (f *fieldWithScroll) TypedKey(*fyne.KeyEvent) {}

// A vertical drag that starts on a text field whose own scroll can move
// vertically goes to the page scroll and gives back the focus the field
// took on touch.
func Test_canvas_VerticalDragOnInnerScrollScrolls(t *testing.T) {
	c := newCanvas(fyne.CurrentDevice()).(*canvas)
	field := newFieldWithScroll()
	box := container.NewVBox(field)
	for range 30 {
		box.Add(widget.NewLabel("row"))
	}
	page := container.NewVScroll(box)
	c.SetContent(page)
	c.Resize(fyne.NewSize(200, 300))
	if !scrollsVertically(field.scroll) || field.scroll.Content.MinSize().Height <= field.scroll.Size().Height {
		t.Fatalf("the field's scroll must overflow vertically: content %v, size %v", field.scroll.Content.MinSize(), field.scroll.Size())
	}

	var got fyne.Draggable
	drag := func(wid fyne.Draggable, ev *fyne.DragEvent) {
		got = wid
		wid.Dragged(ev)
	}
	c.tapDown(fyne.NewPos(50, 15), 0)
	c.Focus(field)
	c.tapMove(fyne.NewPos(50, 5), 0, drag)
	if got != any(page) {
		t.Fatalf("drag went to %T (field scroll: %v), want the page scroll", got, got == any(field.scroll))
	}
	if c.Focused() != nil {
		t.Fatal("the focus taken on touch was kept")
	}
}

// The first pixels of a drag wobble: on a field without focus even a
// mostly horizontal start scrolls the page and never focuses the field;
// on the focused single-line field a wobble scrolls too, and only a
// clearly horizontal drag selects text.
func Test_canvas_DragDirectionOnEntry(t *testing.T) {
	for _, c := range []struct {
		name      string
		focused   bool
		dx, dy    float32
		wantPage  bool
		wantFocus bool
	}{
		{"unfocused, horizontal start", false, 10, 3, true, false},
		{"focused, wobble", true, 5, 4, true, true},
		{"focused, clearly horizontal", true, 10, 1, false, true},
	} {
		entry := widget.NewEntry()
		cv, scroll := entryPage(entry)
		if c.focused {
			cv.Focus(entry)
		}
		var got fyne.Draggable
		drag := func(wid fyne.Draggable, ev *fyne.DragEvent) {
			got = wid
			wid.Dragged(ev)
		}
		cv.tapDown(fyne.NewPos(50, 15), 0)
		cv.tapMove(fyne.NewPos(50+c.dx, 15-c.dy), 0, drag)
		if (got == any(scroll)) != c.wantPage {
			t.Errorf("%s: drag went to %T, want the page %v", c.name, got, c.wantPage)
		}
		if (cv.Focused() == any(entry)) != c.wantFocus {
			t.Errorf("%s: entry focused %v, want %v", c.name, cv.Focused() == any(entry), c.wantFocus)
		}
	}
}
