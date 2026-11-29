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

// Package version exposes the application's version number, the single
// source of truth for the whole project.
package version

import (
	_ "embed"
	"strings"
)

// AppVersion identifies a published release: it changes only when a new
// release is published, together with Build. Not computed from build or
// commit metadata. Shown by: the TUI (/info), `neutrino
// version`/`--version`, and the `neutrino --help` header.
const AppVersion = "0.0.51"

// Build is a finer-grained identifier than AppVersion, YYMMDDNNNN (two-digit
// year, month, day, a 4-digit sequence within that day), updated by hand
// alongside AppVersion, never computed automatically.
const Build = "2611280001"

// Dev is the development counter of builds made between two releases, set
// only by maintainer builds (build tag neutrino_personal). Empty in release
// builds, which therefore show only AppVersion and Build.
var Dev string

// Components lists the network components (Tor, i2pd, Tor Browser)
// embedded in this binary with their versions, one per line: "* name
// version" for a component under trial, "  name version" for one at its
// pinned version. Written into this directory by the build scripts before
// compiling each binary.
//
//go:embed components
var Components string

// ComponentLines returns the "Components:" heading, one line per component
// in Components and, when at least one is under trial, the "* - trial
// version" legend; nil when Components lists nothing.
func ComponentLines() []string {
	var lines []string
	trial := false
	for _, l := range strings.Split(Components, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if strings.HasPrefix(l, "*") {
			trial = true
			lines = append(lines, "* "+strings.TrimSpace(l[1:]))
		} else {
			lines = append(lines, "  "+strings.TrimSpace(l))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	lines = append([]string{"Components:"}, lines...)
	if trial {
		lines = append(lines, "* - trial version")
	}
	return lines
}

// ComponentBlock returns ComponentLines as text, each line ending with a
// newline, or "" when Components lists nothing.
func ComponentBlock() string {
	lines := ComponentLines()
	if lines == nil {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// Full returns AppVersion and Build combined, followed by " Dev.<n>" when Dev
// is set, the single string shown everywhere the project displays its own
// version (TUI /info, `neutrino version`/`--version`/`--help`).
func Full() string {
	s := AppVersion + " (build " + Build + ")"
	if Dev != "" {
		s += " Dev." + Dev
	}
	return s
}
