// Package keymodel holds the rules of the key model: hybrid signatures,
// per-identity device keys, the identity root, device certificates, the
// device graph with its threshold and states, renewals, removal requests,
// seizure declarations, root substitution, confirmation codes and the
// sibling network. It is pure logic: no I/O, no storage, no network.
package keymodel

import (
	"encoding/binary"
	"sort"
)

// encoder builds the canonical byte form of a signed message: every field
// is length-prefixed, so two different field sequences never produce the
// same bytes, and every message starts with a domain label, so a signature
// made for one kind of message never verifies as another kind.
type encoder struct {
	b []byte
}

func newEncoder(domain string) *encoder {
	e := &encoder{}
	e.str("neutrino-keymodel-v1")
	e.str(domain)
	return e
}

func (e *encoder) bytes(p []byte) *encoder {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(p)))
	e.b = append(e.b, l[:]...)
	e.b = append(e.b, p...)
	return e
}

func (e *encoder) str(s string) *encoder { return e.bytes([]byte(s)) }

func (e *encoder) u64(v uint64) *encoder {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.b = append(e.b, b[:]...)
	return e
}

func (e *encoder) i64(v int64) *encoder { return e.u64(uint64(v)) }

func (e *encoder) id(k KeyID) *encoder { return e.bytes(k[:]) }

// ids encodes a set of key IDs in sorted order, so the same set always
// produces the same bytes whatever order the caller built it in.
func (e *encoder) ids(ks []KeyID) *encoder {
	s := append([]KeyID(nil), ks...)
	sort.Slice(s, func(i, j int) bool { return s[i].Less(s[j]) })
	e.u64(uint64(len(s)))
	for _, k := range s {
		e.id(k)
	}
	return e
}

func (e *encoder) out() []byte { return e.b }
