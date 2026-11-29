package keymodel

import (
	"crypto/sha256"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Decision is what a sibling did with an item it was asked about.
type Decision int

const (
	// Received: known, not yet decided: still shown when a contact
	// forwards it.
	Received Decision = iota
	// Decided: applied, signed or refused.
	Decided
)

// Decisions remembers what a sibling did with each item (a root
// substitution, a device, a removal request), so that items forwarded by
// the contacts are shown only when they are new for it.
type Decisions map[KeyID]Decision

// IsNew reports whether a forwarded item must be shown: only if this
// sibling has not decided it yet.
func (d Decisions) IsNew(item KeyID) bool { return d[item] != Decided }

// Decide records that the item has been applied, signed or refused.
func (d Decisions) Decide(item KeyID) { d[item] = Decided }

// RemovalItem identifies a removal request for the forwarding filter.
func RemovalItem(r RemovalRequest) KeyID {
	var id KeyID
	copy(id[:], hashOf(newEncoder("item-removal").id(r.Root).id(r.Target).id(r.Signer).out()))
	return id
}

// Forward is what a contact holds of the identity of the device it
// writes to and passes back to it: the certificate and latest renewal of
// every other device, and the news of the graph, so a device restored
// from an old backup, or from the words alone, learns the devices it
// does not know. Each item is signed by its own author and checked
// against the recipient's graph.
type Forward struct {
	Certs    []DeviceCert `json:"certs,omitempty"`
	Renewals []Renewal    `json:"renewals,omitempty"`
	News     News         `json:"news"`
}

// Empty reports whether f holds nothing.
func (f Forward) Empty() bool {
	return len(f.Certs) == 0 && len(f.Renewals) == 0 && f.News.Empty()
}

// ForwardTo returns what the holder of g passes to device to of g's
// identity.
func (g *Graph) ForwardTo(to KeyID) Forward {
	f := Forward{News: g.News()}
	for _, id := range g.order {
		if id == to {
			continue
		}
		if r, ok := g.LastRenewal(id); ok {
			f.Renewals = append(f.Renewals, r)
		}
		if c, ok := g.Cert(id); ok {
			f.Certs = append(f.Certs, c)
		}
	}
	return f
}

const fingerprintAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Fingerprint returns the fingerprint of a device shown to the user for
// the out-of-band verification: 40 base62 characters in 5 groups.
func Fingerprint(p DevicePub) string {
	id := p.ID()
	r := hkdf.New(sha256.New, id[:], nil, []byte("neutrino-device-fingerprint-v1"))
	out := make([]byte, 40)
	_, _ = io.ReadFull(r, out)
	var b strings.Builder
	for i, v := range out {
		if i > 0 && i%8 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(fingerprintAlphabet[int(v)%62])
	}
	return b.String()
}
