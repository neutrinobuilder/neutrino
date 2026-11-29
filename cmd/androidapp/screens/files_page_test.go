package screens

import (
	"testing"

	"neutrino/internal/i18n"
)

// TestFilesPageEmptyNotice: with no transfer and no file to save, the
// Files page says so, as the desktop File tab.
func TestFilesPageEmptyNotice(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildFiles)
	h.waitText(i18n.T("tui.files_tab_empty"))
}
