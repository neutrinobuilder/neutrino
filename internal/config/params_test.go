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

package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"neutrino/internal/i18n"
)

// TestParamsCoverEveryField: every Config field is in Params, except
// net and the bridge settings, and every Param names a field.
func TestParamsCoverEveryField(t *testing.T) {
	excluded := map[string]bool{"net": true, "bridges_enabled": true, "bridge_default": true, "bridge_fallback": true}
	ty := reflect.TypeFor[Config]()
	fields := map[string]bool{}
	for i := range ty.NumField() {
		name := strings.Split(ty.Field(i).Tag.Get("json"), ",")[0]
		fields[name] = true
		if _, ok := ParamByName(name); !ok && !excluded[name] {
			t.Errorf("field %s missing from Params", name)
		}
		if _, ok := ParamByName(name); ok && excluded[name] {
			t.Errorf("field %s must not be in Params", name)
		}
	}
	seen := map[string]bool{}
	for _, p := range Params {
		if !fields[p.Name] {
			t.Errorf("Param %s names no Config field", p.Name)
		}
		if seen[p.Name] {
			t.Errorf("Param %s listed twice", p.Name)
		}
		seen[p.Name] = true
	}
}

// TestParamsTranslated: every parameter and group has its text.
func TestParamsTranslated(t *testing.T) {
	groups := map[string]bool{}
	for _, p := range Params {
		if got := i18n.T(p.DescKey()); got == p.DescKey() {
			t.Errorf("no text for %s", p.DescKey())
		}
		groups[p.Group] = true
	}
	for g := range groups {
		if got := i18n.T(GroupKey(g)); got == GroupKey(g) {
			t.Errorf("no text for %s", GroupKey(g))
		}
	}
}

// TestDefaultsAreValid: every default value passes its own validation.
func TestDefaultsAreValid(t *testing.T) {
	d := Default()
	for _, p := range Params {
		if _, err := NormalizeParam(p, d.ParamValue(p.Name)); err != nil {
			t.Errorf("default of %s (%q) invalid: %v", p.Name, d.ParamValue(p.Name), err)
		}
	}
}

func TestNormalizeParam(t *testing.T) {
	cases := []struct {
		kind  ParamKind
		input string
		want  string
		ok    bool
	}{
		{KindDuration, "90s", "1m30s", true},
		{KindDuration, " 5m ", "5m", true},
		{KindDuration, "0", "", false},
		{KindDuration, "-1s", "", false},
		{KindDuration, "abc", "", false},
		{KindDurationOrZero, "0", "0s", true},
		{KindDurationOrZero, "30s", "30s", true},
		{KindDurationOrZero, "-5s", "", false},
		{KindInt, "8", "8", true},
		{KindInt, "0", "", false},
		{KindInt, "x", "", false},
		{KindPercent, "0", "0", true},
		{KindPercent, "100", "100", true},
		{KindPercent, "101", "", false},
		{KindBool, "true", "true", true},
		{KindBool, "maybe", "", false},
		{KindLangs, "", "", true},
		{KindLangs, "IT, fr ,it", "it,fr", true},
		{KindLangs, "it,xx", "", false},
	}
	for _, c := range cases {
		got, err := NormalizeParam(Param{Name: "x", Kind: c.kind}, c.input)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("NormalizeParam(%v, %q) = %q, %v; want %q ok=%v", c.kind, c.input, got, err, c.want, c.ok)
		}
	}
}

func TestSetParamRoundTrip(t *testing.T) {
	c := Default()
	for name, input := range map[string]string{
		"message_ttl":                "4m",
		"probe_retry_count":          "7",
		"strong_compression_enabled": "false",
		"decoy_secondary_langs":      "de,ro",
		"time_nuke_timeout":          "0",
	} {
		if err := c.SetParam(name, input); err != nil {
			t.Fatalf("SetParam(%s, %q): %v", name, input, err)
		}
	}
	if c.MessageTTL != "4m" || c.ProbeRetryCount != 7 || c.StrongCompressionEnabled || c.DecoySecondaryLangs != "de,ro" || c.TimeNukeTimeout != "0s" {
		t.Errorf("values not stored: %+v", c)
	}
	if got := c.ParamValue("probe_retry_count"); got != "7" {
		t.Errorf("ParamValue(probe_retry_count) = %q", got)
	}
	if err := c.SetParam("net", "i2p"); err == nil {
		t.Error("SetParam accepted net, which is not editable here")
	}
	if err := c.SetParam("message_ttl", "0"); err == nil || c.MessageTTL != "4m" {
		t.Errorf("invalid value stored or accepted: err=%v value=%q", err, c.MessageTTL)
	}
}

func TestFormatDuration(t *testing.T) {
	for in, want := range map[string]string{
		"720h": "720h", "720h0m0s": "720h", "1h30m": "1h30m", "1h0m5s": "1h0m5s",
		"90s": "1m30s", "5m": "5m", "0s": "0s", "350ms": "350ms", "2h1m": "2h1m",
	} {
		d, err := time.ParseDuration(in)
		if err != nil {
			t.Fatal(err)
		}
		got := FormatDuration(d)
		if got != want {
			t.Errorf("FormatDuration(%s) = %q, want %q", in, got, want)
		}
		if back, err := time.ParseDuration(got); err != nil || back != d {
			t.Errorf("FormatDuration(%s) = %q does not parse back", in, got)
		}
	}
}

func TestParamValueCompactsStoredDuration(t *testing.T) {
	var c Config
	c.SiblingDetachAfter = "720h0m0s"
	if got := c.ParamValue("sibling_detach_after"); got != "720h" {
		t.Fatalf("ParamValue = %q, want 720h", got)
	}
}

// TestInviteQueueTimeoutAtMostOneHour: invite_queue_timeout is refused
// above one hour, and a longer stored value counts as one hour.
func TestInviteQueueTimeoutAtMostOneHour(t *testing.T) {
	c := Default()
	if err := c.SetParam("invite_queue_timeout", "1h"); err != nil {
		t.Fatalf("1h: %v", err)
	}
	if err := c.SetParam("invite_queue_timeout", "61m"); err == nil {
		t.Fatal("61m accepted")
	}
	c.InviteQueueTimeout = "5h"
	if d := c.InviteQueueTimeoutDuration(); d != MaxInviteQueueTimeout {
		t.Fatalf("stored 5h counts as %v", d)
	}
}
