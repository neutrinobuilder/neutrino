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

package main

import (
	"bytes"
	"testing"
)

func TestQRPayloadRoundTrip(t *testing.T) {
	data := []byte("content\x00with bytes")
	name, got, err := unpackQRPayload(packQRPayload("report.pdf", data))
	if err != nil || name != "report.pdf" || !bytes.Equal(got, data) {
		t.Fatalf("got %q %q %v", name, got, err)
	}
	name, got, err = unpackQRPayload(packQRPayload("empty.txt", nil))
	if err != nil || name != "empty.txt" || len(got) != 0 {
		t.Fatalf("empty file: got %q %q %v", name, got, err)
	}
}

// TestQRPayloadNameStaysInFolder: a name carrying a path is reduced to
// its last element, never a way out of the chosen folder.
func TestQRPayloadNameStaysInFolder(t *testing.T) {
	for in, want := range map[string]string{
		"../../etc/passwd": "passwd",
		"/abs/path/x.bin":  "x.bin",
		"..":               "received",
		"":                 "received",
	} {
		name, _, err := unpackQRPayload(packQRPayload(in, []byte("x")))
		if err != nil || name != want {
			t.Errorf("name %q → %q (%v), want %q", in, name, err, want)
		}
	}
}

func TestQRPayloadTruncated(t *testing.T) {
	for _, p := range [][]byte{nil, {0}, {0, 5, 'a'}} {
		if _, _, err := unpackQRPayload(p); err == nil {
			t.Errorf("payload %v accepted", p)
		}
	}
}
