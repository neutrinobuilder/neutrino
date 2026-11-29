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

//go:build neutrino_agent

package tornode

import "io"

// SetAgentLog copies every Tor log line to w, with the onion service
// events (descriptor publication and fetch, introduction, rendezvous),
// directory requests, guard selection and streams at info level and
// addresses unscrubbed. Agent mode only (e2e tests): call before StartTor.
func SetAgentLog(w io.Writer) {
	agentLog = w
	agentLogArgs = []string{"--Log", "[rend,circ,dir,guard,edge]info [*]notice stdout", "--SafeLogging", "0"}
}
