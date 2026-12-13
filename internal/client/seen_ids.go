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

package client

// SeenIDs remembers the msgIDs of the messages already shown in a room,
// so that a copy its sender re-encrypted past the message TTL is never
// shown twice. An entry lasts as long as the room: the host keeps the
// delivery queue of a member who is offline for any length of time, so
// the sender may re-encrypt an unacknowledged message long after its
// first arrival.
type SeenIDs struct {
	at map[uint64]struct{}
}

// Seen records msgID and reports whether it had already arrived.
func (s *SeenIDs) Seen(msgID uint64) bool {
	if s.at == nil {
		s.at = make(map[uint64]struct{})
	}
	_, dup := s.at[msgID]
	s.at[msgID] = struct{}{}
	return dup
}

// Has reports, without recording it, whether msgID already arrived.
func (s *SeenIDs) Has(msgID uint64) bool {
	_, ok := s.at[msgID]
	return ok
}

// Len returns how many msgIDs are remembered.
func (s *SeenIDs) Len() int { return len(s.at) }
