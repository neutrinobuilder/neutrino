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

package devicenet

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestCaseLines: the case text for 1 to 5 devices, and the line on the
// devices missing.
func TestCaseLines(t *testing.T) {
	i18n.SetActive(i18n.ParseLang("en"))
	cases := []struct {
		n, s int
		want []string
	}{
		{1, 2, []string{"recover the identity with the 24 words", "speak as you until you replace"}},
		{2, 2, []string{"the other alone is not enough", "speak as you until you replace"}},
		{3, 2, []string{"of one: the others remove it at once", "Theft of one device", "Theft of 2 devices"}},
		{4, 2, []string{"of up to 2: the others", "Theft of one device", "Theft of 2 devices"}},
		{5, 3, []string{"of up to 2: the others", "Theft of up to 2 devices", "Theft of 3 devices"}},
		{3, 3, []string{"the others alone are not enough", "speak as you until you replace"}},
	}
	for _, c := range cases {
		got := CaseLines(c.n, c.s)
		if len(got) != len(c.want) {
			t.Fatalf("%d devices, S=%d: %q", c.n, c.s, got)
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%d devices, S=%d, line %d: %q lacks %q", c.n, c.s, i, got[i], w)
			}
		}
	}
	if l := MissingLine(2, 2); !strings.Contains(l, "at least 3 devices are needed: 1 missing") {
		t.Errorf("2 devices: %q", l)
	}
	if l := MissingLine(3, 3); !strings.Contains(l, "theft of 2 devices") || !strings.Contains(l, "at least 5 devices are needed: 2 missing") {
		t.Errorf("3 devices, S=3: %q", l)
	}
	if l := MissingLine(5, 3); l != "" {
		t.Errorf("5 devices: %q", l)
	}
}

// TestMissingLineSingular: one device missing is said in the singular.
func TestMissingLineSingular(t *testing.T) {
	defer i18n.SetActive(i18n.LangEN)
	i18n.SetActive(i18n.LangIT)
	if l := MissingLine(2, 2); !strings.HasSuffix(l, "ne manca 1.") {
		t.Errorf("one missing: %q", l)
	}
	if l := MissingLine(1, 2); !strings.HasSuffix(l, "ne mancano 2.") {
		t.Errorf("two missing: %q", l)
	}
	if l := MissingLine(4, 3); !strings.HasSuffix(l, "ne manca 1.") {
		t.Errorf("one missing, S=3: %q", l)
	}
	if k := MissingKey("tui.remove_short_dismissed", 1); !strings.Contains(i18n.T(k), "ne manca %d") {
		t.Errorf("removal text, one missing: %q", i18n.T(k))
	}
}

// TestIdentityLinesToConfirm: a device to confirm says who confirmed it,
// out of how many, and which devices have not confirmed it yet.
func TestIdentityLinesToConfirm(t *testing.T) {
	defer i18n.SetActive(i18n.LangEN)
	i18n.SetActive(i18n.LangIT)
	me, tmux, xp := keymodel.KeyID{1}, keymodel.KeyID{2}, keymodel.KeyID{3}
	sum := keystore.OwnSummary{Valid: 2, Threshold: 2, Mine: keymodel.Valid, Label: "workstation", ID: me}
	others := []keystore.OwnDevice{
		{ID: tmux, Label: "tmux", State: keymodel.Valid},
		{ID: xp, Fingerprint: "CZuyy3x4", State: keymodel.ToConfirm, ConfirmedBy: []keymodel.KeyID{tmux}, ConfirmRequired: 2, ConfirmMissing: []keymodel.KeyID{me}},
	}
	text := strings.Join(IdentityLines(sum, others, nil), "\n")
	want := "CZuyy3x4  da confermare  confermato da: tmux (1 di 2); manca la conferma di: workstation (questo device)"
	if !strings.Contains(text, want) {
		t.Fatalf("missing %q in:\n%s", want, text)
	}
	others[1].ConfirmedBy, others[1].ConfirmMissing = nil, nil
	if text := strings.Join(IdentityLines(sum, others, nil), "\n"); !strings.Contains(text, "confermato da: nessuno (0 di 2)") || strings.Contains(text, "manca la conferma") {
		t.Fatalf("no confirmation:\n%s", text)
	}
}

// TestIdentityLinesOwnFingerprint: /dev-list shows this device's
// fingerprint under its line, for the out-of-band comparison with a
// contact that does not have this identity among its devices yet.
func TestIdentityLinesOwnFingerprint(t *testing.T) {
	defer i18n.SetActive(i18n.LangEN)
	i18n.SetActive(i18n.LangIT)
	sum := keystore.OwnSummary{Valid: 1, Threshold: 2, Mine: keymodel.Valid, Label: "workstation", ID: keymodel.KeyID{1}, Fingerprint: "AbCd1234 EfGh5678"}
	text := strings.Join(IdentityLines(sum, nil, nil), "\n")
	if !strings.Contains(text, "workstation (questo device)  valido\n    impronta: AbCd1234 EfGh5678") {
		t.Fatalf("own fingerprint missing:\n%s", text)
	}
}

// TestIdentityLinesDeviceStatus: each other device of the identity shows
// "no longer in use or broken" when a removal request says so, its
// latest sign of life, raised to the sibling heartbeat when later, the
// date it goes away by itself when no longer in use, and its
// fingerprint.
func TestIdentityLinesDeviceStatus(t *testing.T) {
	defer i18n.SetActive(i18n.LangEN)
	i18n.SetActive(i18n.LangIT)
	renewed := time.Date(2026, 12, 8, 10, 0, 0, 0, time.Local)
	beat := time.Date(2026, 12, 9, 11, 0, 0, 0, time.Local)
	expiry := time.Date(2027, 1, 7, 10, 0, 0, 0, time.Local)
	sum := keystore.OwnSummary{Valid: 2, Threshold: 2, Mine: keymodel.Valid, Label: "workstation", ID: keymodel.KeyID{1}}
	others := []keystore.OwnDevice{
		{ID: keymodel.KeyID{2}, Label: "workstation", Fingerprint: "OldFp123", State: keymodel.Valid, Dismissed: true, Expiry: expiry, LastSign: renewed},
		{ID: keymodel.KeyID{3}, Label: "phone", Fingerprint: "PhoneFp1", State: keymodel.Valid, Expiry: expiry, LastSign: renewed, Sibling: []byte{9}},
	}
	RaiseLastSign(others, func(id []byte) time.Time {
		if bytes.Equal(id, []byte{9}) {
			return beat
		}
		return time.Time{}
	})
	text := strings.Join(IdentityLines(sum, others, nil), "\n")
	for _, want := range []string{
		"  workstation  valido · non più in uso o rotto · ultimo segno di vita 2026-12-08 10:00 · si toglie da solo il 2027-01-07 10:00\n    impronta: OldFp123",
		"  phone  valido · ultimo segno di vita 2026-12-09 11:00\n    impronta: PhoneFp1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
}
