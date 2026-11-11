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

package devchan

import (
	"bytes"
	"testing"
)

func TestUpdateBlobAndSignatures(t *testing.T) {
	a, b, c := newDevice(t, "a"), newDevice(t, "b"), newDevice(t, "c")
	root := bytes.Repeat([]byte{7}, 32)
	content, err := SealUpdate(root, a.self.DeviceID, 1, []byte("state"))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := NewBlob(a.self, 1, content)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyBlob(blob, a.peer) {
		t.Fatal("valid blob rejected")
	}
	if got, ok := OpenUpdate(root, blob); !ok || string(got) != "state" {
		t.Fatalf("update not opened: %q %v", got, ok)
	}
	if _, ok := OpenUpdate(bytes.Repeat([]byte{8}, 32), blob); ok {
		t.Fatal("opened under another root")
	}
	moved := blob
	moved.Counter = 2
	if _, ok := OpenUpdate(root, moved); ok {
		t.Fatal("content opened under another blob ID")
	}

	relayed := blob
	relayed.Chain = append(relayed.Chain, []byte("b"))
	if !VerifyBlob(relayed, a.peer) || !relayed.InChain([]byte("b")) {
		t.Fatal("extending the chain must not break the signature")
	}
	tampered := blob
	tampered.Content = append([]byte(nil), blob.Content...)
	tampered.Content[0] ^= 1
	if VerifyBlob(tampered, a.peer) {
		t.Fatal("tampered blob accepted")
	}
	if VerifyBlob(blob, b.peer) {
		t.Fatal("blob accepted under another device's key")
	}

	ack, err := NewAck(b.self, blob)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyAck(ack, blob, b.peer) {
		t.Fatal("valid ack rejected")
	}
	if VerifyAck(ack, blob, c.peer) || VerifyAck(ack, moved, b.peer) {
		t.Fatal("ack accepted for another device or blob")
	}
}

// TestUpdateBuckets: payloads of different lengths within a bucket
// give contents of the same size, the next bucket a larger one, and
// every payload comes back exactly.
func TestUpdateBuckets(t *testing.T) {
	a := newDevice(t, "a")
	root := bytes.Repeat([]byte{7}, 32)
	sizes := map[int]int{}
	for _, n := range []int{0, 1, 100, 252, 253, 600} {
		payload := bytes.Repeat([]byte{'x'}, n)
		content, err := SealUpdate(root, a.self.DeviceID, 5, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := OpenUpdate(root, Blob{EmitterID: a.self.DeviceID, Counter: 5, Content: content})
		if !ok || !bytes.Equal(got, payload) {
			t.Fatalf("payload of %d bytes not recovered", n)
		}
		sizes[n] = len(content)
	}
	if sizes[0] != sizes[1] || sizes[1] != sizes[100] || sizes[100] != sizes[252] {
		t.Fatalf("same bucket, different sizes: %v", sizes)
	}
	if sizes[253] != sizes[252]+256 || sizes[600] != sizes[252]+768 {
		t.Fatalf("unexpected bucket sizes: %v", sizes)
	}
}
