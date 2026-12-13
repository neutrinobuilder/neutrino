package keymodel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Card is what an identity shows to be added as a contact (URI and QR):
// its root, the certificates of its graph as the device showing it sees
// it, in topological order, and which device shows it. The holder's graph
// starts in that order, so a device known to the holder only later always
// comes after the ones that let it in. Legacy carries keys of the previous
// protocol still used until it is removed.
type Card struct {
	Root   RootPub      `json:"root"`
	Chain  []DeviceCert `json:"chain"`
	Shown  KeyID        `json:"shown"`
	Legacy CardLegacy   `json:"legacy,omitempty"`
}

// Device returns the device showing the card.
func (c Card) Device() DevicePub {
	for _, cert := range c.Chain {
		if cert.Device.ID() == c.Shown {
			return cert.Device
		}
	}
	return DevicePub{}
}

// CardLegacy holds the identity's keys of the previous protocol: its
// identity key, which a rotation may have moved away from the root's
// Ed25519 half, and its ML-KEM-768 and ML-DSA-65 keys.
type CardLegacy struct {
	Identity []byte `json:"identity,omitempty"`
	MLKEM    []byte `json:"mlkem,omitempty"`
	MLDSA    []byte `json:"mldsa,omitempty"`
}

// ErrBadCard is returned for a card that does not hold together.
var ErrBadCard = errors.New("keymodel: malformed identity card")

// Encode returns the card as URL-safe text.
func (c Card) Encode() (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeCard parses and checks a card: well-formed keys, a certificate of
// that root, and a root signature over it.
func DecodeCard(s string) (Card, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Card{}, ErrBadCard
	}
	var c Card
	if err := json.Unmarshal(b, &c); err != nil {
		return Card{}, ErrBadCard
	}
	if !c.Root.Valid() || !chainHolds(c.Chain, c.Shown) {
		return Card{}, ErrBadCard
	}
	if _, err := c.Graph(0); err != nil {
		return Card{}, ErrBadCard
	}
	return c, nil
}

// Graph returns the holder's first view of the card's identity, built
// from the chain. The showing device must be valid in it.
func (c Card) Graph(now int64) (*Graph, error) {
	g := NewGraph(c.Root, Threshold(1))
	for _, cert := range c.Chain {
		if err := g.AddDevice(cert, now); err != nil {
			return nil, err
		}
	}
	// Endorsements by devices later in the chain than the device they
	// endorse.
	for _, cert := range c.Chain {
		for _, e := range cert.Endorsements {
			_ = g.AddEndorsement(cert.Device.ID(), e)
		}
	}
	if st, _ := g.State(c.Device().ID(), now); st != Valid {
		return nil, ErrBadCard
	}
	return g, nil
}

// Clone returns an independent copy of the graph, so that a holder can
// change it while others still read the old one.
func (g *Graph) Clone() *Graph {
	b, err := json.Marshal(g)
	if err != nil {
		return nil
	}
	var c Graph
	if err := json.Unmarshal(b, &c); err != nil {
		return nil
	}
	return &c
}

// Member is how a host shows a member of its room to the other members:
// the member's root, the certificate of the device it entered with, and
// its legacy keys. It proves only that the root certified the device; that
// the device is valid is checked by the host, or by a member that knows
// the identity as a contact, against its own graph.
type Member struct {
	Root   RootPub    `json:"root"`
	Cert   DeviceCert `json:"cert"`
	Legacy CardLegacy `json:"legacy,omitempty"`
}

// Encode returns the member as URL-safe text.
func (m Member) Encode() (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeMember parses and checks a member: well-formed keys, a certificate
// of that root, and the root's signature over it.
func DecodeMember(s string) (Member, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Member{}, ErrBadCard
	}
	var m Member
	if err := json.Unmarshal(b, &m); err != nil {
		return Member{}, ErrBadCard
	}
	if !m.Root.Valid() || m.Cert.Root != m.Root.ID() || !m.Cert.Device.Valid() ||
		!m.Root.Verify(CertMsg(m.Cert.Root, m.Cert.Device, m.Cert.Issued), m.Cert.RootSig) {
		return Member{}, ErrBadCard
	}
	return m, nil
}
