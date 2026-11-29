package screens

import (
	"testing"
	"time"

	"neutrino/internal/shared"
)

func TestConsoleLineContentStripsTimestamp(t *testing.T) {
	ts := shared.Now()
	line := ts + " • test event"
	if got := consoleLineContent(line); got != " • test event" {
		t.Errorf("consoleLineContent = %q, want \" • test event\"", got)
	}
}

func TestConsoleLineContentShortLineUnchanged(t *testing.T) {
	if got := consoleLineContent("short"); got != "short" {
		t.Errorf("consoleLineContent(\"short\") = %q, want unchanged", got)
	}
}

func TestCompactConsoleLinesCollapsesConsecutiveDuplicates(t *testing.T) {
	ts1 := shared.Now()
	time.Sleep(time.Millisecond)
	ts2 := shared.Now()
	lines := []string{
		ts1 + " • probe enabled",
		ts2 + " • probe enabled",
		ts2 + " • a different event",
	}
	got := compactConsoleLines(lines)
	want := []string{ts2 + " • probe enabled", ts2 + " • a different event"}
	if len(got) != len(want) {
		t.Fatalf("compactConsoleLines = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCompactConsoleLinesDoesNotMutateSource(t *testing.T) {
	ts := shared.Now()
	src := []string{ts + " • a", ts + " • a"}
	origLen := len(src)
	_ = compactConsoleLines(src)
	if len(src) != origLen {
		t.Error("compactConsoleLines must not mutate the source slice")
	}
}

func TestDaysSinceLocalZeroValue(t *testing.T) {
	if got := daysSinceLocal(time.Time{}); got != 0 {
		t.Errorf("daysSinceLocal(zero value) = %d, want 0", got)
	}
}

func TestDaysSinceLocalToday(t *testing.T) {
	if got := daysSinceLocal(time.Now()); got != 0 {
		t.Errorf("daysSinceLocal(today) = %d, want 0", got)
	}
}

func TestDaysSinceLocalPastDays(t *testing.T) {
	past := time.Now().AddDate(0, 0, -3)
	if got := daysSinceLocal(past); got != 3 {
		t.Errorf("daysSinceLocal(3 giorni fa) = %d, want 3", got)
	}
}

func TestDaysSinceLocalFutureClampsToZero(t *testing.T) {
	future := time.Now().AddDate(0, 0, 5)
	if got := daysSinceLocal(future); got != 0 {
		t.Errorf("daysSinceLocal(future) = %d, want 0 (never negative)", got)
	}
}

func TestRunDebugCommand(t *testing.T) {
	st := newTestState(t, "alice")
	defer st.SetDebugEnabled(false)

	runDebugCommand(st, "on")
	if !st.DebugOn() {
		t.Error("/pgm-debug on must enable debug mode")
	}
	before := len(st.ConsoleLines())
	runDebugCommand(st, "")
	if len(st.ConsoleLines()) != before+1 {
		t.Error("/pgm-debug without arguments must report the current state in the Console")
	}
	runDebugCommand(st, "off")
	if st.DebugOn() {
		t.Error("/pgm-debug off must turn it off")
	}
	before = len(st.ConsoleLines())
	runDebugCommand(st, "invalid-argument")
	if len(st.ConsoleLines()) != before+1 {
		t.Error("/pgm-debug with an unknown argument must still report an error in the Console")
	}
}

func TestRunCompactCommand(t *testing.T) {
	st := newTestState(t, "alice")
	runCompactCommand(st, "on")
	if !st.CompactOn() {
		t.Error("/pgm-compact on must turn compaction on")
	}
	runCompactCommand(st, "off")
	if st.CompactOn() {
		t.Error("/pgm-compact off must turn it off")
	}
}
