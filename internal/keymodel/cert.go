package keymodel

import "errors"

// MaxRenewal is the longest validity a renewal can give a device at a
// holder, fixed by the protocol.
const MaxRenewal int64 = 30 * 24 * 3600

// ClockWindow is how far the time written in a renewal may be from the
// holder's own clock.
const ClockWindow int64 = 3600

// Threshold returns the threshold S for n devices: at least 2, and n must
// be at least 2S-1, so S = n+1 with 2n+1 devices.
func Threshold(n int) int {
	s := (n + 1) / 2
	if s < 2 {
		return 2
	}
	return s
}

// Endorsement is a device's signature on another device's certificate,
// or on a change of the device set. In the sibling network an
// endorsement may come through an invitation the signer issued (carried
// in a backup): Sig is then the invitation key's, and Invite holds that
// key with the signer's network-key signature over it.
type Endorsement struct {
	Signer KeyID       `json:"signer"`
	Sig    HybridSig   `json:"sig"`
	Invite *InviteCert `json:"invite,omitempty"`
}

// DeviceCert certifies that a device belongs to an identity: signed by the
// root, and endorsed by the devices that let it in.
type DeviceCert struct {
	Root         KeyID         `json:"root"`
	Device       DevicePub     `json:"device"`
	Issued       int64         `json:"issued"`
	RootSig      HybridSig     `json:"root_sig"`
	Endorsements []Endorsement `json:"endorsements,omitempty"`
}

// CertMsg is the message signed by the root and endorsed by the devices.
func CertMsg(root KeyID, dev DevicePub, issued int64) []byte {
	e := newEncoder("device-cert")
	e.id(root)
	dev.encode(e)
	e.i64(issued)
	return e.out()
}

// IssueCert creates a certificate signed by the root.
func IssueCert(root *RootKey, dev DevicePub, issued int64) DeviceCert {
	rid := root.ID()
	return DeviceCert{
		Root:    rid,
		Device:  dev,
		Issued:  issued,
		RootSig: root.signer.sign(CertMsg(rid, dev, issued)),
	}
}

// Endorse adds the signature of an existing device of the identity.
func (c *DeviceCert) Endorse(k *DeviceKey) {
	c.Endorsements = append(c.Endorsements, Endorsement{
		Signer: k.ID(),
		Sig:    k.signer.sign(CertMsg(c.Root, c.Device, c.Issued)),
	})
}

// Errors returned by the graph.
var (
	ErrWrongRoot     = errors.New("keymodel: certificate of another identity")
	ErrBadSignature  = errors.New("keymodel: invalid signature")
	ErrUnknownDevice = errors.New("keymodel: unknown device")
	ErrDuplicate     = errors.New("keymodel: already known")
	ErrClock         = errors.New("keymodel: time too far from the holder's clock")
	ErrBadThreshold  = errors.New("keymodel: threshold does not match the device count")
)
