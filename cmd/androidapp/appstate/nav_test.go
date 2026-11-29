package appstate

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func labelBuilder(text string) func() fyne.CanvasObject {
	return func() fyne.CanvasObject { return widget.NewLabel(text) }
}

// labelText descends into any nested container.Stack (root→content, see
// the comment on Navigator.root in nav.go) to find the first
// *widget.Label, needed because NewNavigator always wraps the real
// content in root/content to make room for the interface lock overlay,
// even when that overlay is never shown.
func labelText(o fyne.CanvasObject) string {
	for {
		if l, ok := o.(*widget.Label); ok {
			return l.Text
		}
		c, ok := o.(*fyne.Container)
		if !ok || len(c.Objects) == 0 {
			return ""
		}
		o = c.Objects[0]
	}
}

func TestNavigatorPushShowsContentDirectlyWithoutOutlet(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Push(labelBuilder("A"))
	if got := labelText(win.Content()); got != "A" {
		t.Fatalf("Content() after Push = %q, want \"A\"", got)
	}

	n.Push(labelBuilder("B"))
	if got := labelText(win.Content()); got != "B" {
		t.Fatalf("Content() after the second Push = %q, want \"B\"", got)
	}
}

func TestNavigatorPopReturnsToPreviousScreen(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Push(labelBuilder("A"))
	n.Push(labelBuilder("B"))

	if ok := n.Pop(); !ok {
		t.Fatal("Pop() = false with two screens on the stack, want true")
	}
	if got := labelText(win.Content()); got != "A" {
		t.Fatalf("Content() after Pop = %q, want \"A\"", got)
	}
}

func TestNavigatorPopOnSingleScreenIsNoop(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Push(labelBuilder("only"))
	if ok := n.Pop(); ok {
		t.Fatal("Pop() = true with a single screen on the stack, want false (no-op)")
	}
	if got := labelText(win.Content()); got != "only" {
		t.Fatalf("Content() after a no-op Pop = %q, want unchanged \"only\"", got)
	}
}

func TestNavigatorReplaceKeepsSameStackDepth(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Push(labelBuilder("A"))
	n.Push(labelBuilder("B"))
	n.Replace(labelBuilder("B2"))

	if got := labelText(win.Content()); got != "B2" {
		t.Fatalf("Content() after Replace = %q, want \"B2\"", got)
	}
	// Pop must return to "A", not "B": Replace must not have added an
	// extra level to the stack.
	if ok := n.Pop(); !ok {
		t.Fatal("Pop() after Replace = false, want true (two levels: A, B2)")
	}
	if got := labelText(win.Content()); got != "A" {
		t.Fatalf("Content() after Pop following Replace = %q, want \"A\"", got)
	}
}

func TestNavigatorReplaceOnEmptyStackBehavesLikePush(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Replace(labelBuilder("first"))
	if got := labelText(win.Content()); got != "first" {
		t.Fatalf("Content() after Replace on an empty stack = %q, want \"first\"", got)
	}
	// With a single level, Pop must remain a no-op.
	if ok := n.Pop(); ok {
		t.Fatal("Pop() = true after a single Replace, want false")
	}
}

func TestNavigatorSetOutletDrawsInsideContainerAndResetsStack(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	n.Push(labelBuilder("preOutlet"))

	outlet := container.NewStack()
	n.SetOutlet(outlet)

	n.Push(labelBuilder("inOutlet"))

	// The window's content must not have been touched by Push after
	// SetOutlet: it must end up inside the outlet, not on win.SetContent.
	if got := labelText(win.Content()); got == "inOutlet" {
		t.Fatal("Push after SetOutlet wrote to win.Content() instead of the outlet")
	}
	if len(outlet.Objects) != 1 {
		t.Fatalf("outlet.Objects ha %d elementi, want 1", len(outlet.Objects))
	}
	if got := labelText(outlet.Objects[0]); got != "inOutlet" {
		t.Fatalf("outlet.Objects[0] = %q, want \"inOutlet\"", got)
	}

	// SetOutlet must reset the previous stack: a Pop now must be a no-op
	// (a single level, "inOutlet"), not return to "preOutlet".
	if ok := n.Pop(); ok {
		t.Fatal("Pop() after SetOutlet = true, want false: the previous stack should have been cleared")
	}
}

func TestNavigatorResetAbandonsOutletAndStack(t *testing.T) {
	win := test.NewTempWindow(t, widget.NewLabel("root"))
	n := NewNavigator(win)

	outlet := container.NewStack()
	n.SetOutlet(outlet)
	n.Push(labelBuilder("inOutlet"))

	n.Reset(labelBuilder("freshRoot"))

	// After Reset, show() must go back to writing on the whole window, no
	// longer into the torn-down outlet.
	if got := labelText(win.Content()); got != "freshRoot" {
		t.Fatalf("Content() after Reset = %q, want \"freshRoot\" (outlet dropped)", got)
	}
	if ok := n.Pop(); ok {
		t.Fatal("Pop() after Reset = true, want false: new single-level stack")
	}
}
