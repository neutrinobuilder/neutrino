// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package screens

import (
	"os"
	"path/filepath"
	"testing"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// TestWizardProposesDeviceModel: the device name field starts with the
// phone's model, shown and editable; emptied, the proposed name is used.
func TestWizardProposesDeviceModel(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\n[ \"$1\" = ro.product.model ] && printf 'Pixel 7\\n'\n"
	if err := os.WriteFile(filepath.Join(dir, "getprop"), []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	h := newUIHarness(t)
	h.st.Draft = &appstate.WizardDraft{PasswordFile: "f", PasswordIdentity: "i", DuressPassword: "d"}
	h.show(BuildWizardDevice)
	label := h.entry(i18n.T("android.device_label_prompt"))
	if got := h.entryText(label); got != "Pixel 7" {
		t.Fatalf("proposed name = %q, want Pixel 7", got)
	}
	fillPasswords(h, i18n.T("android.net_password_prompt"), "net-pwd-1", "net-pwd-1")
	h.setEntry(label, "  ")
	h.tap(i18n.T("android.continue"))
	if h.st.Draft.DeviceLabel != "Pixel 7" {
		t.Fatalf("emptied name saved as %q, want Pixel 7", h.st.Draft.DeviceLabel)
	}
}
