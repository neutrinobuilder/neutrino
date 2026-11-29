package screens

import (
	"fmt"
	"strings"
	"testing"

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
