package keymodel

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
)

// Knock tags. A knock carries in clear a tag the receiving device checks
// before decrypting anything: an HMAC keyed by a static X25519 secret only
// the two ends can compute. Between two devices that know each other the
// secret is between their encryption keys; a device its contact does not
// know yet uses its identity root's knock key instead, and proves the
// device with its certificate inside the sealed part.
const (
	deviceTagLabel = "neutrino-knock-device-v1"
	rootTagLabel   = "neutrino-knock-root-v1"
)

var (
	// ErrKnockTag is returned for a knock whose tag matches nothing known.
	ErrKnockTag = errors.New("keymodel: knock tag matches no known device")
	// ErrKnockSender is returned for a knock whose sealed sender does not
	// match its tag, lacks the certificate its tag requires, or is not
	// addressed to this device.
	ErrKnockSender = errors.New("keymodel: knock sender does not match its tag")
)

func tagOf(secret []byte, label string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func dhTag(priv *ecdh.PrivateKey, peer []byte, label string) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, ErrBadKey
	}
	s, err := priv.ECDH(pub)
	if err != nil {
		return nil, ErrBadKey
	}
	return tagOf(s, label), nil
}

// KnockEnvelope is the clear body of a knock: the tag and the part sealed
// to the receiving device.
type KnockEnvelope struct {
	Tag     []byte `json:"tag"`
	Payload string `json:"payload"`
}

type knockInner struct {
	From    DevicePub         `json:"from"`
	Chain   []DeviceCert      `json:"chain,omitempty"`
	Renewal *Renewal          `json:"renewal,omitempty"`
	News    *News             `json:"news,omitempty"`
	Forward *Forward          `json:"forward,omitempty"`
	Sub     *RootSubstitution `json:"sub,omitempty"`
	To      KeyID             `json:"to"`
	Ts      int64             `json:"ts"`
	Body    []byte            `json:"body"`
	Sig     HybridSig         `json:"sig"`
}

// KnockMsg is what the sending device signs: receiver, time and body.
func KnockMsg(to KeyID, ts int64, body []byte) []byte {
	return newEncoder("knock").id(to).i64(ts).bytes(body).out()
}

// SealKnock builds a knock from device from to device to. rootKnock is nil
// when to already knows from; otherwise it is the sender's root knock key,
// and chain, the certificates of the sender's graph in topological order,
// must hold from's own, so that to can add from to its graph. chain may
// travel with a tag between devices too, to keep to's graph current.
// extra carries what else the knock holds, each item signed by its own
// author.
func SealKnock(from *DeviceKey, chain []DeviceCert, rootKnock *ecdh.PrivateKey, extra KnockExtra, to DevicePub, body []byte, now int64) (KnockEnvelope, error) {
	var rootTag []byte
	if rootKnock != nil {
		var err error
		if rootTag, err = RootKnockTag(rootKnock, to); err != nil {
			return KnockEnvelope{}, err
		}
	}
	return SealKnockTagged(from, chain, rootTag, extra, to, body, now)
}

// RootKnockTag returns the tag of the root whose knock key is rootKnock
// toward device to: the same for every knock between them, so it can be
// computed once and kept.
func RootKnockTag(rootKnock *ecdh.PrivateKey, to DevicePub) ([]byte, error) {
	return dhTag(rootKnock, to.EncX, rootTagLabel)
}

// SealKnockTagged is SealKnock with the root's tag already computed
// (RootKnockTag); a nil rootTag uses the tag between the devices.
func SealKnockTagged(from *DeviceKey, chain []DeviceCert, rootTag []byte, extra KnockExtra, to DevicePub, body []byte, now int64) (KnockEnvelope, error) {
	tag := rootTag
	if tag == nil {
		var err error
		if tag, err = dhTag(from.EncX25519(), to.EncX, deviceTagLabel); err != nil {
			return KnockEnvelope{}, err
		}
	} else if !chainHolds(chain, from.ID()) {
		return KnockEnvelope{}, ErrKnockSender
	}
	in := knockInner{From: from.Public(), Chain: chain, Renewal: extra.Renewal, News: extra.News, Forward: extra.Forward, Sub: extra.Substitution, To: to.ID(), Ts: now, Body: body}
	in.Sig = from.Signer().sign(KnockMsg(in.To, now, body))
	raw, err := json.Marshal(in)
	if err != nil {
		return KnockEnvelope{}, err
	}
	sealed, err := to.Seal(raw)
	if err != nil {
		return KnockEnvelope{}, err
	}
	return KnockEnvelope{Tag: tag, Payload: sealed}, nil
}

// KnockExtra is what a knock carries besides its body and chain.
type KnockExtra struct {
	// Renewal, when not nil, is the sender's latest renewal.
	Renewal *Renewal
	// News, when not nil, holds the signed items of the sender's graph
	// (removals, declarations, revocations).
	News *News
	// Forward, when not nil, holds what the sender knows of the
	// recipient's own identity (Graph.ForwardTo).
	Forward *Forward
	// Substitution, when not nil, is a substitution of the sender's
	// root, announced with the endorsements the sender holds.
	Substitution *RootSubstitution
}

// KnockMatch is what a tag identified: the owner (the identity root of a
// contact, or this device's own root for a sibling) and, for a tag between
// devices, the sending device.
type KnockMatch struct {
	Owner  KeyID
	Device KeyID
	ByRoot bool
}

// TagIndex maps the tags this device accepts to their sender. Tags are
// static, so the index is built once and changed only when the known
// devices change.
type TagIndex struct {
	mu   sync.RWMutex
	me   *DeviceKey
	tags map[string]KnockMatch
}

// NewTagIndex returns an empty index for device me.
func NewTagIndex(me *DeviceKey) *TagIndex {
	return &TagIndex{me: me, tags: map[string]KnockMatch{}}
}

// AddDevice accepts knocks from device dev of owner.
func (ix *TagIndex) AddDevice(owner KeyID, dev DevicePub) error {
	t, err := dhTag(ix.me.EncX25519(), dev.EncX, deviceTagLabel)
	if err != nil {
		return err
	}
	ix.mu.Lock()
	ix.tags[string(t)] = KnockMatch{Owner: owner, Device: dev.ID()}
	ix.mu.Unlock()
	return nil
}

// AddRoot accepts knocks from devices of root not known yet.
func (ix *TagIndex) AddRoot(root RootPub) error {
	t, err := dhTag(ix.me.EncX25519(), root.Knock, rootTagLabel)
	if err != nil {
		return err
	}
	ix.mu.Lock()
	ix.tags[string(t)] = KnockMatch{Owner: root.ID(), ByRoot: true}
	ix.mu.Unlock()
	return nil
}

// Reset empties the index, before it is rebuilt.
func (ix *TagIndex) Reset() {
	ix.mu.Lock()
	ix.tags = map[string]KnockMatch{}
	ix.mu.Unlock()
}

// Lookup returns what tag identifies.
func (ix *TagIndex) Lookup(tag []byte) (KnockMatch, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	m, ok := ix.tags[string(tag)]
	return m, ok
}

// OpenedKnock is a knock opened and checked.
type OpenedKnock struct {
	Match KnockMatch
	From  DevicePub
	// Chain, always present for a knock tagged by the root: the caller
	// adds it to the owner's graph and accepts the knock only if the
	// sender is valid there.
	Chain   []DeviceCert
	Renewal *Renewal
	// News are items of the owner's graph; the caller applies them to it,
	// where each is checked against its own author.
	News News
	// Forward, when not nil, holds items of the recipient's own graph
	// as the sender knows them; the caller checks each against that
	// graph.
	Forward *Forward
	// Substitution, when not nil, replaces the root of the sender's
	// identity; the caller checks it against the owner's graph.
	Substitution *RootSubstitution
	Ts           int64
	Body         []byte
}

// Open checks env's tag, decrypts it and checks its sender: the device
// matched by the tag, or for a root tag a device whose certificate names
// that root. The time is the sender's and is not checked: a knock is
// sealed to one device and only that device can read it, and a knock
// prepared in advance (the rescue pod's revocations) must stay valid.
func (ix *TagIndex) Open(env KnockEnvelope) (OpenedKnock, error) {
	m, ok := ix.Lookup(env.Tag)
	if !ok {
		return OpenedKnock{}, ErrKnockTag
	}
	raw, err := ix.me.Open(env.Payload)
	if err != nil {
		return OpenedKnock{}, err
	}
	var in knockInner
	if err := json.Unmarshal(raw, &in); err != nil {
		return OpenedKnock{}, err
	}
	if in.To != ix.me.ID() || !in.From.Valid() {
		return OpenedKnock{}, ErrKnockSender
	}
	if !in.From.Verify(KnockMsg(in.To, in.Ts, in.Body), in.Sig) {
		return OpenedKnock{}, ErrBadSignature
	}
	// Between known devices a chain of another root is dropped, not
	// refused: the sender may still present the root its identity has
	// replaced to a holder that already applied the new one.
	var chain []DeviceCert
	for _, c := range in.Chain {
		if c.Root == m.Owner {
			chain = append(chain, c)
		} else if m.ByRoot {
			return OpenedKnock{}, ErrKnockSender
		}
	}
	in.Chain = chain
	if m.ByRoot {
		if !chainHolds(in.Chain, in.From.ID()) {
			return OpenedKnock{}, ErrKnockSender
		}
		m.Device = in.From.ID()
	} else if in.From.ID() != m.Device {
		return OpenedKnock{}, ErrKnockSender
	}
	if in.Renewal != nil && (in.Renewal.Device != in.From.ID() || in.Renewal.Root != m.Owner) {
		in.Renewal = nil
	}
	if in.Sub != nil && in.Sub.OldRoot != m.Owner && in.Sub.NewRoot.ID() != m.Owner {
		in.Sub = nil
	}
	out := OpenedKnock{Match: m, From: in.From, Chain: in.Chain, Renewal: in.Renewal, Forward: in.Forward, Substitution: in.Sub, Ts: in.Ts, Body: in.Body}
	if in.News != nil {
		out.News = *in.News
	}
	return out, nil
}

// chainHolds reports whether chain holds the certificate of device id.
func chainHolds(chain []DeviceCert, id KeyID) bool {
	for _, c := range chain {
		if c.Device.ID() == id {
			return true
		}
	}
	return false
}
