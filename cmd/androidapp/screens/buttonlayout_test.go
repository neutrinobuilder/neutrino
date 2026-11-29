package screens

import (
	"testing"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestAutoHideLabelTakesNoRoomWhenEmpty(t *testing.T) {
	test.NewTempApp(t)
	l := newAutoHideLabel()
	box := container.NewVBox(widget.NewLabel("a"), l, widget.NewLabel("b"))
	empty := box.MinSize().Height
	if l.Visible() {
		t.Fatal("new label is visible with no text")
	}
	l.SetText("error")
	if !l.Visible() || box.MinSize().Height <= empty {
		t.Fatal("label with text is not shown")
	}
	l.SetText("")
	if l.Visible() || box.MinSize().Height != empty {
		t.Fatal("label emptied again still takes room")
	}
}

func TestLeadingButtonKeepsTapOnButton(t *testing.T) {
	test.NewTempApp(t)
	tapped := false
	btn := widget.NewButton("x", func() { tapped = true })
	obj := leadingButton(btn, "first\nsecond")
	if btn.Text != "" {
		t.Fatalf("button text = %q, want empty", btn.Text)
	}
	if obj.MinSize().Height <= btn.MinSize().Height {
		t.Fatal("two-line text does not grow the row")
	}
	test.Tap(btn)
	if !tapped {
		t.Fatal("tap not delivered to the button")
	}
}
