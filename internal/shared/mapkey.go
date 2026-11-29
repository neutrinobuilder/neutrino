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

import "encoding/hex"

// HexKey is the map key of binary values (public keys, device IDs):
// their lowercase hex encoding. Every map indexed by a binary value uses
// it, in memory and on disk: raw bytes converted to a string are not
// valid UTF-8 and JSON replaces them with U+FFFD, changing the key. The
// empty HexKey is the key of no value (e.g. a device placeholder).
type HexKey string

// KeyOf returns the HexKey of the concatenation of parts.
func KeyOf(parts ...[]byte) HexKey {
	n := 0
	for _, p := range parts {
		n += hex.EncodedLen(len(p))
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = hex.AppendEncode(out, p)
	}
	return HexKey(out)
}

// Bytes returns the binary value k encodes, nil if k is empty or not
// valid hex.
func (k HexKey) Bytes() []byte {
	b, err := hex.DecodeString(string(k))
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}
