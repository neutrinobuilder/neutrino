package screens

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
)

// TestConsoleCommandListAllImplemented: every command offered in the
// Console list runs something; none answers "not implemented". The
// commands that end the session or lock it are left out of the run.
func TestConsoleCommandListAllImplemented(t *testing.T) {
	skip := map[i18n.CmdID]bool{client.CmdNukex: true, client.CmdQuit: true, client.CmdLock: true, client.CmdActive: true, client.CmdHealth: true}
	h := newSessionHarness(t)
	h.show(BuildConsole)
	for _, c := range client.CommandList() {
		if roomOnlyCommands[c.ID] || unavailableCommands[c.ID] || skip[c.ID] {
			continue
		}
		h.ui(func() { dispatchGlobalCommand(h.app, h.st, c.Cmd) })
		notImpl := fmt.Sprintf(i18n.T("android.err_command_not_implemented"), c.Cmd)
		for _, l := range h.st.ConsoleLines() {
			if strings.Contains(l, notImpl) {
				t.Errorf("%s offered in the Console list but not implemented", c.Cmd)
			}
		}
	}
}

// TestConsoleOfflineNetworkCommands: before the connection a network
// command answers "not connected", a local one runs, /net-connect opens
// the connection page and /net-disconnect says there is nothing to stop.
func TestConsoleOfflineNetworkCommands(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildConsole)
	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/sec-remote-nuke") })
	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/net-disconnect") })
	lines := strings.Join(h.st.ConsoleLines(), "\n")
	if !strings.Contains(lines, i18n.T("tui.err_not_connected")) {
		t.Fatal("a network command must be refused before the connection")
	}
	if !strings.Contains(lines, i18n.T("tui.err_not_connected_plain")) {
		t.Fatal("/net-disconnect must say there is no connection")
	}
	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/net-connect") })
	h.waitText(i18n.T("tui.conn_title"))
}

// /net-disconnect writes its Console line as an event, with the time
// in front, as the desktop does.
func TestConsoleNetDisconnectLineHasTime(t *testing.T) {
	h := newSessionHarness(t)
	h.markConnected()
	h.show(BuildConsole)
	h.ui(func() { dispatchGlobalCommand(h.app, h.st, "/net-disconnect") })
	want := " • " + i18n.T("tui.net_disconnected")
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, l := range h.st.ConsoleLines() {
			if strings.HasSuffix(l, want) && len(l) > len(want) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no timed disconnection line: %q", h.st.ConsoleLines())
		}
		h.ui(func() {})
		time.Sleep(50 * time.Millisecond)
	}
}

// The shell's network button names the configured network before the
// connection and the network in use after, as the desktop network tab.
func TestShellNetworkButtonLabel(t *testing.T) {
	h := newSessionHarness(t)
	h.st.Config.Net = "i2p"
	h.ui(func() { enterShell(h.app, h.st) })
	h.tapExact(i18n.T("android.console_title"))
	found := false
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if bt, _, ok := buttonOf(o); ok && bt.Text == "I2P" {
				found = true
			}
		}
	})
	if !found {
		t.Fatalf("no network button labelled I2P before the connection: %q", h.texts())
	}
	h.st.Config.Net = "tor"
	if got := netLabel(h.st); got != "Tor" {
		t.Fatalf("not connected, Tor configured: label %q", got)
	}
	h.st.NetworkName = "I2P"
	if got := netLabel(h.st); got != "I2P" {
		t.Fatalf("connected on I2P: label %q", got)
	}
}

// TestConsoleCommandListTwoMoreRows: the expanded command list is two
// command buttons taller than the base 220.
func TestConsoleCommandListTwoMoreRows(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildConsole)
	h.tap(i18n.T("android.console_commands_label"))
	var got, want float32
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			s, ok := o.(*container.Scroll)
			if !ok {
				continue
			}
			box, ok := s.Content.(*fyne.Container)
			if !ok || len(box.Objects) == 0 {
				continue
			}
			if !holdsCommandButton(box.Objects[0]) {
				continue
			}
			got = s.MinSize().Height
			want = 220 + 2*box.Objects[0].MinSize().Height
		}
	})
	if want == 0 {
		t.Fatal("command list not found in the Console")
	}
	if got != want {
		t.Errorf("command list height %v, want %v (220 plus two buttons)", got, want)
	}
}

// holdsCommandButton reports whether o is, or contains, a button whose
// text is a slash command.
func holdsCommandButton(o fyne.CanvasObject) bool {
	switch v := o.(type) {
	case *widget.Button:
		return strings.HasPrefix(v.Text, "/")
	case *fyne.Container:
		for _, c := range v.Objects {
			if holdsCommandButton(c) {
				return true
			}
		}
	}
	return false
}
