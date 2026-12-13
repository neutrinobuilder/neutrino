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

package shared

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// peerAnswerTimeout bounds PeerAnswers when ctx has no deadline.
const peerAnswerTimeout = 60 * time.Second

// errNoHTTPAnswer is returned when the peer replies with something other
// than an HTTP status line.
var errNoHTTPAnswer = errors.New("peer did not answer with HTTP")

// PeerAnswers sends GET /health on conn, an open connection to a
// contact's address, and waits for the first line of the reply: a dial
// that succeeds does not prove the peer is up, because an I2P STREAM
// CONNECT reports OK as soon as the destination's lease set is known,
// which stays cached for minutes after the peer is gone. Any HTTP status
// counts as an answer, a silenced server's 404 included.
func PeerAnswers(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(peerAnswerTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write([]byte("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		return err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return errNoHTTPAnswer
	}
	return nil
}
