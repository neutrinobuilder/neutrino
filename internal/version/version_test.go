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

package version

import (
	"regexp"
	"testing"
)

func TestAppVersionFormat(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(AppVersion) {
		t.Fatalf("AppVersion %q doesn't match the N.N.N format", AppVersion)
	}
}

func TestBuildFormat(t *testing.T) {
	if !regexp.MustCompile(`^\d{10}$`).MatchString(Build) {
		t.Fatalf("Build %q doesn't match the YYMMDDNNNN format (10 digits)", Build)
	}
}

func TestComponentBlock(t *testing.T) {
	saved := Components
	defer func() { Components = saved }()

	Components = ""
	if got := ComponentBlock(); got != "" {
		t.Fatalf("ComponentBlock() with no components = %q, want empty", got)
	}

	Components = "  Tor 0.4.9.16\n\n  i2pd 2.61.0\n"
	want := "Components:\n  Tor 0.4.9.16\n  i2pd 2.61.0\n"
	if got := ComponentBlock(); got != want {
		t.Fatalf("ComponentBlock() without trials = %q, want %q", got, want)
	}

	Components = "  Tor 0.4.9.16\n* i2pd 3.0.0\n"
	want = "Components:\n  Tor 0.4.9.16\n* i2pd 3.0.0\n* - trial version\n"
	if got := ComponentBlock(); got != want {
		t.Fatalf("ComponentBlock() with a trial = %q, want %q", got, want)
	}
}

func TestFull(t *testing.T) {
	saved := Dev
	defer func() { Dev = saved }()

	Dev = ""
	want := AppVersion + " (build " + Build + ")"
	if got := Full(); got != want {
		t.Fatalf("Full() with Dev unset = %q, want %q", got, want)
	}

	Dev = "15"
	want = AppVersion + " (build " + Build + ") Dev.15"
	if got := Full(); got != want {
		t.Fatalf("Full() with Dev=15 = %q, want %q", got, want)
	}
}
