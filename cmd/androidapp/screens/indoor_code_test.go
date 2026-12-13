package screens

import (
	"fmt"
	"testing"

	"neutrino/internal/i18n"
)

// TestIndoorCodeDialogs: in an indoor sync the device to confirm shows
// its code with what to do; the valid device asks the code of the device
// named in the sync and hands back what is typed; closing the sync hides
// what is still shown.
func TestIndoorCodeDialogs(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildDevices)
	c := newIndoorCodePrompts(h.st)
	p := c.prompts()

	p.ShowCode("ABCDEFGH")
	h.waitText(fmt.Sprintf(i18n.T("tui.indoor_code_shown"), "ABCDEFGH") + "\n\n" + i18n.T("android.indoor_code_shown_hint"))

	got := make(chan string, 1)
	go func() {
		code, _ := p.AskCode("alice2-device", false)
		got <- code
	}()
	h.waitText(fmt.Sprintf(i18n.T("tui.confirm_code_prompt"), "alice2-device"))
	h.setEntry(h.entry(""), "JKFQDYYB")
	h.tap(i18n.T("android.ok"))
	if code := <-got; code != "JKFQDYYB" {
		t.Fatalf("code %q", code)
	}

	c.close()
	settle()
	if h.hasText("ABCDEFGH") {
		t.Fatal("the code is still shown after the sync")
	}
}

// TestPreConnectIndoorSync: the page before connecting offers the indoor
// sync with another device of the identity before Tor/I2P start; it runs
// from there, a wrong network password refused, the outcome also in the
// Console.
func TestPreConnectIndoorSync(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildPreConnect)
	h.waitText(i18n.T("android.preconnect_indoor"))
	h.set(i18n.T("android.net_password_prompt"), "wrong")
	h.tap(i18n.T("android.indoor_sync_button"))
	h.waitText(i18n.T("tui.err_net_password_wrong"))
	// The outcome stays in the Console once the page is left.
	waitConsole(h, i18n.T("tui.err_net_password_wrong"))
}
