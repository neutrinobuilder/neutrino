package screens

import (
	"testing"

	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
)

// TestConsoleLineColors: Console lines keep their color, as on desktop:
// errors red, contacts online green, the rest in the text color.
func TestConsoleLineColors(t *testing.T) {
	segs := consoleSegments([]appstate.ConsoleLine{
		{Text: "plain"},
		{Text: "error", Tone: appstate.ToneError},
		{Text: "● online: bob", Tone: appstate.ToneOK},
	})
	want := []string{string(theme.ColorNameForeground), string(theme.ColorNameError), string(theme.ColorNameSuccess)}
	for i, s := range segs {
		if got := string(s.(*widget.TextSegment).Style.ColorName); got != want[i] {
			t.Errorf("line %d: color %q, want %q", i, got, want[i])
		}
	}
	st := &appstate.State{}
	st.AppendConsoleError("boom")
	if l := st.ConsoleStyledLines(); len(l) != 1 || l[0].Tone != appstate.ToneError {
		t.Fatalf("AppendConsoleError line: %+v", l)
	}
}
