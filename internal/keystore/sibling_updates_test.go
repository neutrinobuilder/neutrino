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

package keystore

import (
	"testing"
	"time"

	"neutrino/internal/devchan"
)

// TestPruneBlobs: a blob stays until every sibling relayed or
// acknowledged it and every real identity tried it, or until it
// expires; one of this device's own needs no marks.
func TestPruneBlobs(t *testing.T) {
	self, s1, s2 := []byte("self"), []byte("s1"), []byte("s2")
	now := time.Now()
	d := DeviceSection{DeviceID: self, Siblings: []SiblingEntry{{DeviceID: s1}, {DeviceID: s2}}}
	fromS1 := StoredBlob{Blob: devchan.Blob{EmitterID: s1, Counter: 1, Chain: [][]byte{s1, self}}, Received: now}
	own := StoredBlob{Blob: devchan.Blob{EmitterID: self, Counter: 1, Chain: [][]byte{self}}, Received: now}

	check := func(name string, sb StoredBlob, expiry time.Duration, real int, kept bool) {
		t.Helper()
		d.Blobs = []StoredBlob{sb}
		d.pruneBlobs(now.Add(time.Hour), expiry, real)
		if got := len(d.Blobs) == 1; got != kept {
			t.Fatalf("%s: kept=%v, want %v", name, got, kept)
		}
	}
	tried := fromS1
	tried.Marks = [][]byte{[]byte("m1"), []byte("m2")}
	check("not tried by every identity", StoredBlob{Blob: fromS1.Blob, Received: now, Marks: [][]byte{[]byte("m1")}, Acks: [][]byte{s2}}, 0, 2, true)
	check("not relayed to s2", tried, 0, 2, true)
	tried.Acks = [][]byte{s2}
	check("relayed and tried", tried, 0, 2, false)
	check("expired", fromS1, 30*time.Minute, 2, false)
	check("own, not relayed", own, 0, 2, true)
	own.Acks = [][]byte{s1, s2}
	check("own, relayed", own, 0, 2, false)
}
