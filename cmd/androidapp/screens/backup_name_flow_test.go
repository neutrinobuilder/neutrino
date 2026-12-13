//go:build !race

package screens

import (
	"testing"

	"neutrino/internal/i18n"
)

// TestBackupNameProposed: the backup page proposes the identity's name
// for the file, the last one used once a backup has named it.
func TestBackupNameProposed(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildBackup)
	if got := h.entryText(h.entry(i18n.T("tui.backup_name_title"))); got != "alice" {
		t.Fatalf("proposed name %q, want the username", got)
	}
	if err := h.st.Session.SaveBackupName(h.st.KsPath, "casa"); err != nil {
		t.Fatal(err)
	}
	h.show(BuildBackup)
	if got := h.entryText(h.entry(i18n.T("tui.backup_name_title"))); got != "casa" {
		t.Fatalf("proposed name %q, want the last one used", got)
	}
}
