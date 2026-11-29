package keystore

import (
	"bytes"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/keymodel"
)

// encodeMember returns the encoded member (keymodel.Member) of the
// identity with root and graph g, with its device dev.
func encodeMember(root keymodel.RootPub, g *keymodel.Graph, dev keymodel.KeyID, identity, mlkem, mldsa []byte) string {
	cert, ok := g.Cert(dev)
	if !ok {
		return ""
	}
	s, _ := keymodel.Member{Root: root, Cert: cert, Legacy: keymodel.CardLegacy{Identity: identity, MLKEM: mlkem, MLDSA: mldsa}}.Encode()
	return s
}

// encodeCard returns the encoded card of the identity with root and graph
// g, shown by device shown.
func encodeCard(root keymodel.RootPub, g *keymodel.Graph, shown keymodel.KeyID, identity, mlkem, mldsa []byte) string {
	var chain []keymodel.DeviceCert
	for _, id := range g.Devices() {
		cert, _ := g.Cert(id)
		chain = append(chain, cert)
	}
	card := keymodel.Card{Root: root, Chain: chain, Shown: shown, Legacy: keymodel.CardLegacy{
		Identity: identity, MLKEM: mlkem, MLDSA: mldsa,
	}}
	s, _ := card.Encode()
	return s
}

// AuthorizeDevice returns the identity device dev belongs to, among this
// identity and its contacts, after merging into that identity's graph the
// certificates of chain that name its root: ok only if dev is valid there.
// member is that identity with dev (keymodel.Member, encoded), as the
// other members of a room are shown it. changed reports that a graph
// changed and the keystore needs saving.
func (ks *Keystore) AuthorizeDevice(dev keymodel.DevicePub, chain []keymodel.DeviceCert) (identityPub []byte, member string, changed, ok bool) {
	if !dev.Valid() {
		return nil, "", false, false
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	now := time.Now().UTC().Unix()
	id := dev.ID()
	try := func(root keymodel.RootPub, g *keymodel.Graph) (*keymodel.Graph, bool, bool) {
		if g == nil {
			return nil, false, false
		}
		var own []keymodel.DeviceCert
		for _, c := range chain {
			if c.Root == root.ID() {
				own = append(own, c)
			}
		}
		_, known := g.Device(id)
		if !known && len(own) == 0 {
			return nil, false, false
		}
		ng := g
		merged := false
		if len(own) > 0 {
			if ng = g.Clone(); ng == nil {
				return nil, false, false
			}
			merged = mergeCerts(ng, own, now)
		}
		if p, ok := ng.Device(id); !ok || !bytes.Equal(p.Sign.Ed, dev.Sign.Ed) {
			return nil, false, false
		}
		return ng, merged, ng.Active(id, now)
	}
	if r, err := ks.modelRootLocked(); err == nil {
		root := r.Public()
		if g, merged, valid := try(root, ks.ModelGraph); g != nil {
			if merged {
				ks.ModelGraph, changed = g, true
			}
			if !valid {
				return nil, "", changed, false
			}
			return append([]byte(nil), ks.IdentityPubKey()...), encodeMember(root, g, id, ks.IdentityPubKey(), ks.MLKEMPubBytes(), ks.MLDSAPubBytes()), changed, true
		}
	}
	for i := range ks.Contacts {
		c := &ks.Contacts[i]
		if c.ModelRoot == nil {
			continue
		}
		g, merged, valid := try(*c.ModelRoot, c.ModelGraph)
		if g == nil {
			continue
		}
		if merged {
			c.ModelGraph, changed = g, true
		}
		if !valid {
			return nil, "", changed, false
		}
		return append([]byte(nil), c.IdentityPub...), encodeMember(*c.ModelRoot, g, id, c.IdentityPub, c.MLKEMPub, c.MLDSAPub), changed, true
	}
	return nil, "", changed, false
}

// ValidDeviceOf reports whether dev is a valid device of identity
// identityPub (this identity or a contact) in this identity's graph.
func (ks *Keystore) ValidDeviceOf(identityPub []byte, dev keymodel.DevicePub) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g, _ := ks.graphOfLocked(identityPub)
	if g == nil {
		return false
	}
	p, ok := g.Device(dev.ID())
	if !ok || !bytes.Equal(p.Sign.Ed, dev.Sign.Ed) {
		return false
	}
	return g.Active(dev.ID(), time.Now().UTC().Unix())
}

// ContactAddresses returns the addresses of the valid devices of contact
// pub, in the order of its graph.
func (ks *Keystore) ContactAddresses(pub []byte) []string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g, idx := ks.graphOfLocked(pub)
	if g == nil || idx < 0 {
		return nil
	}
	now := time.Now().UTC().Unix()
	var out []string
	for _, id := range g.Devices() {
		if g.Active(id, now) {
			p, _ := g.Device(id)
			if a := ks.deviceAddressLocked(p); a != "" {
				out = append(out, a)
			}
		}
	}
	return out
}

// OwnChain returns the certificates of this identity's graph.
func (ks *Keystore) OwnChain() []keymodel.DeviceCert {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.ownCertsLocked()
}

// ModelDevicePub returns the public key of this device for the identity.
func (ks *Keystore) ModelDevicePub() (keymodel.DevicePub, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	p := ks.modelDevicePubLocked()
	if p == nil {
		return keymodel.DevicePub{}, ErrNoModelDevice
	}
	return *p, nil
}

// SignAsDevice signs msg, built by one of internal/keymodel's message
// builders, with this device's key for the identity.
func (ks *Keystore) SignAsDevice(msg []byte) (keymodel.HybridSig, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	k, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return keymodel.HybridSig{}, err
	}
	return k.Sign(msg), nil
}

// OpenAsDevice decrypts what was sealed to this device's key for the
// identity (keymodel.DevicePub.Seal).
func (ks *Keystore) OpenAsDevice(sealed string) ([]byte, error) {
	ks.mu.Lock()
	k, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	ks.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return k.Open(sealed)
}

// Authorize is AuthorizeDevice for the local server, saving the keystore
// when a graph changed.
func (o DeviceKeys) Authorize(dev keymodel.DevicePub, chain []keymodel.DeviceCert) ([]byte, string, bool) {
	pub, member, changed, ok := o.KS.AuthorizeDevice(dev, chain)
	if changed && o.OnChanged != nil {
		o.OnChanged()
	}
	return pub, member, ok
}

// Device returns this device's public key for the identity.
func (o DeviceKeys) Device() (keymodel.DevicePub, error) { return o.KS.ModelDevicePub() }

// Sign signs msg with this device's key for the identity.
func (o DeviceKeys) Sign(msg []byte) (keymodel.HybridSig, error) { return o.KS.SignAsDevice(msg) }

// VerifyMember reports whether the device of member m, shown by a room's
// host as a device of identity identityPub, can be trusted: for this
// identity or a contact, it must be valid in this identity's graph once
// m's certificate is added; for any other identity, the host's check stands and m
// need only belong to identityPub.
func (ks *Keystore) VerifyMember(identityPub []byte, m keymodel.Member) bool {
	ks.mu.Lock()
	known := bytes.Equal(identityPub, ks.IdentityPubKey()) || ks.findContactIdxByPubLocked(identityPub) >= 0
	ks.mu.Unlock()
	if !known {
		return bytes.Equal(m.Legacy.Identity, identityPub)
	}
	owner, _, _, ok := ks.AuthorizeDevice(m.Cert.Device, []keymodel.DeviceCert{m.Cert})
	return ok && bytes.Equal(owner, identityPub)
}

// RoomAuth returns how this device authenticates in room groupID hosted
// by identity hostPub (this identity for a room it hosts itself): its
// device key, the certificates of its graph, the check that the device
// answering for the room is a valid device of hostPub, and the check of
// each member shown by the host, recorded for the room
// (NoteRoomMember) once accepted.
func (ks *Keystore) RoomAuth(hostPub []byte, groupID string) client.DeviceAuth {
	dev, _ := ks.ModelDevicePub()
	host := append([]byte(nil), hostPub...)
	return client.DeviceAuth{
		Device:     dev,
		Chain:      ks.OwnChain,
		Sign:       ks.SignAsDevice,
		Open:       ks.OpenAsDevice,
		VerifyHost: func(p keymodel.DevicePub) bool { return ks.ValidDeviceOf(host, p) },
		VerifyMember: func(identityPub []byte, m keymodel.Member) bool {
			if !ks.VerifyMember(identityPub, m) {
				return false
			}
			ks.NoteRoomMember(groupID, m)
			return true
		},
	}
}

// StillValid reports whether dev is still a valid device of identity
// identityPub, for the server to expel a device no longer valid.
func (o DeviceKeys) StillValid(identityPub []byte, dev keymodel.DevicePub) bool {
	return o.KS.ValidDeviceOf(identityPub, dev)
}
