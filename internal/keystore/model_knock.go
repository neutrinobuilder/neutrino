package keystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

var (
	// ErrNoModelDevice is returned when no known device of the recipient
	// has the requested address.
	ErrNoModelDevice = errors.New("keystore: no known device at that address")
	// ErrKnockDevice is returned for a knock from a device that is not
	// valid in its owner's graph.
	ErrKnockDevice = errors.New("keystore: knock from a device that is not valid")
	// ErrKnockToConfirm is returned for a probe_ping from a contact's
	// device still to confirm: it is answered only with what this device
	// knows of the contact's identity (ToConfirmReply).
	ErrKnockToConfirm = errors.New("keystore: probe from a device to confirm")
	// ErrKnockOwner is returned for a knock whose tag names an identity
	// no longer known.
	ErrKnockOwner = errors.New("keystore: knock from an unknown identity")
)

// renewEvery is how often this device renews its own certificate.
const renewEvery = 24 * time.Hour

// SetNetKind sets the network the addresses are computed for.
func (ks *Keystore) SetNetKind(k transport.Kind) {
	ks.mu.Lock()
	ks.netKind = k
	ks.mu.Unlock()
}

func (ks *Keystore) deviceAddressLocked(p keymodel.DevicePub) string {
	return transport.AddressOf(ks.netKind, ed25519.PublicKey(p.Sign.Ed), p.EncX)
}

// DeviceAddress returns the network address of device p.
func (ks *Keystore) DeviceAddress(p keymodel.DevicePub) string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.deviceAddressLocked(p)
}

// ModelServiceKey returns the key this device publishes the identity's
// hidden service with: its own device key, never the root.
func (ks *Keystore) ModelServiceKey() (transport.ServiceKey, error) {
	dev, err := ks.ModelDevice()
	if err != nil {
		return transport.ServiceKey{}, err
	}
	return transport.ServiceKey{Sign: dev.Signer().Ed25519(), EncX: dev.EncX25519().Bytes()}, nil
}

// OwnAddress returns this device's address for the identity.
func (ks *Keystore) OwnAddress() string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	dev, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return ""
	}
	return ks.deviceAddressLocked(dev.Public())
}

// OwnCard returns the card this device shows to be added as a contact.
func (ks *Keystore) OwnCard() (keymodel.Card, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	root, err := ks.rootPubLocked()
	if err != nil {
		return keymodel.Card{}, err
	}
	dev, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return keymodel.Card{}, err
	}
	if ks.ModelGraph == nil {
		return keymodel.Card{}, ErrNoModelDevice
	}
	if _, ok := ks.ModelGraph.Device(dev.ID()); !ok {
		return keymodel.Card{}, ErrNoModelDevice
	}
	return keymodel.Card{Root: root, Chain: ks.ownCertsLocked(), Shown: dev.ID(), Legacy: keymodel.CardLegacy{
		Identity: ks.IdentityPubKey(), MLKEM: ks.MLKEMPubBytes(), MLDSA: ks.MLDSAPubBytes(),
	}}, nil
}

// ContactFromCard returns a new contact for the identity shown by card.
func ContactFromCard(username, localName string, card keymodel.Card, now time.Time) (Contact, error) {
	g, err := card.Graph(now.UTC().Unix())
	if err != nil {
		return Contact{}, err
	}
	root := card.Root
	identity := root.Sign.Ed
	if len(card.Legacy.Identity) == ed25519.PublicKeySize {
		identity = card.Legacy.Identity
	}
	return Contact{
		Username:    username,
		LocalName:   localName,
		IdentityPub: append([]byte(nil), identity...),
		MLKEMPub:    card.Legacy.MLKEM,
		MLDSAPub:    card.Legacy.MLDSA,
		ModelRoot:   &root,
		ModelGraph:  g,
	}, nil
}

// graphOfLocked returns the graph of identity pub: this identity's own, or
// a contact's. idx is the contact's index, -1 for the own graph.
func (ks *Keystore) graphOfLocked(pub []byte) (g *keymodel.Graph, idx int) {
	if bytes.Equal(pub, ks.IdentityPubKey()) {
		return ks.ModelGraph, -1
	}
	for i := range ks.Contacts {
		if bytes.Equal(ks.Contacts[i].IdentityPub, pub) {
			return ks.Contacts[i].ModelGraph, i
		}
	}
	if now, ok := ks.renamed[shared.KeyOf(pub)]; ok {
		for i := range ks.Contacts {
			if bytes.Equal(ks.Contacts[i].IdentityPub, now) {
				return ks.Contacts[i].ModelGraph, i
			}
		}
	}
	return nil, -1
}

// firstValidAddressLocked returns the address of the first valid device
// of g other than skip.
func (ks *Keystore) firstValidAddressLocked(g *keymodel.Graph, skip keymodel.KeyID) string {
	if g == nil {
		return ""
	}
	now := time.Now().UTC().Unix()
	for _, id := range g.Devices() {
		if id == skip {
			continue
		}
		if g.Active(id, now) {
			p, _ := g.Device(id)
			return ks.deviceAddressLocked(p)
		}
	}
	return ""
}

// ContactAddress returns the address of the first valid device of the
// identity pub (a contact), empty when none is known.
func (ks *Keystore) ContactAddress(pub []byte) string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g, idx := ks.graphOfLocked(pub)
	if idx < 0 {
		return ""
	}
	return ks.firstValidAddressLocked(g, keymodel.KeyID{})
}

// SiblingAddress returns the identity address of the known sibling
// deviceID, empty when its device key is not known.
func (ks *Keystore) SiblingAddress(deviceID []byte) string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, d := range ks.KnownDevices {
		if bytes.Equal(d.DeviceID, deviceID) && d.ModelDevice != nil {
			return ks.deviceAddressLocked(*d.ModelDevice)
		}
	}
	return ""
}

// SealKnockTo seals kp for the device at address addr of identity
// recipientPub: a contact, or this identity for the device itself and
// its siblings. The tag is the one between the two devices once the
// recipient device has shown it knows this one (a knock received from
// it), the root's with this device's chain before. A probe carries this
// device's latest renewal, renewed first when due.
func (ks *Keystore) SealKnockTo(recipientPub ed25519.PublicKey, addr string, kp shared.KnockPayload) (string, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	now := time.Now().UTC()
	root, err := ks.rootPubLocked()
	if err != nil {
		return "", err
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return "", err
	}
	g, gIdx := ks.graphOfLocked(recipientPub)
	if g == nil {
		return "", ErrNoModelDevice
	}
	var target *keymodel.DevicePub
	for _, id := range g.Devices() {
		if st, _ := g.State(id, now.Unix()); st == keymodel.Revoked {
			continue
		}
		p, _ := g.Device(id)
		if ks.deviceAddressLocked(p) == addr {
			target = &p
			break
		}
	}
	if target == nil {
		return "", ErrNoModelDevice
	}
	// A contact that has not applied the substitution of this
	// identity's root yet still knows the old root and its graph.
	ownGraph := ks.ModelGraph
	oldSide := gIdx >= 0 && ks.substitutionPendingForLocked(recipientPub)
	if oldSide {
		if old := ks.oldRootPubLocked(); old != nil && ks.ModelOldGraph != nil {
			root, ownGraph = *old, ks.ModelOldGraph
		} else {
			oldSide = false
		}
	}
	var renewal *keymodel.Renewal
	if kp.Type == "probe_ping" || kp.Type == "probe_ack" {
		if oldSide {
			t := now.Unix()
			r := keymodel.NewRenewal(root.ID(), me, t, t+keymodel.MaxRenewal)
			renewal = &r
		} else {
			ks.renewModelLocked(root.ID(), me, now)
			renewal = ks.ModelRenewal
		}
	}
	body, err := json.Marshal(kp)
	if err != nil {
		return "", err
	}
	// The probes carry the whole own graph, so the contacts learn every
	// device of the identity and the endorsements that let it in; they
	// and the knocks between siblings carry its news too.
	var chain []keymodel.DeviceCert
	if renewal != nil {
		chain = certsOf(ownGraph)
	}
	var news *keymodel.News
	if carriesNews(kp.Type) && ownGraph != nil {
		if n := ownGraph.News(); !n.Empty() {
			news = &n
		}
	}
	extra := keymodel.KnockExtra{Renewal: renewal, News: news}
	if ks.ModelSubstitution != nil && (oldSide || gIdx < 0) && carriesNews(kp.Type) {
		sub := *ks.ModelSubstitution
		extra.Substitution = &sub
	}
	// The answer to a contact's probe hands its device back what this
	// device knows of that contact's identity.
	if kp.Type == "probe_ack" && gIdx >= 0 {
		if f := g.ForwardTo(target.ID()); !f.Empty() {
			extra.Forward = &f
		}
	}
	var env keymodel.KnockEnvelope
	if target.ID() == me.ID() || ks.ModelKnownBy[target.ID().String()] {
		env, err = keymodel.SealKnock(me, chain, nil, extra, *target, body, now.Unix())
	} else {
		tag, terr := ks.rootKnockTagLocked(root.ID(), oldSide, *target)
		if terr != nil {
			return "", terr
		}
		env, err = keymodel.SealKnockTagged(me, certsOf(ownGraph), tag, extra, *target, body, now.Unix())
	}
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(shared.KnockEnvelope{Tag: env.Tag, Payload: env.Payload})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// carriesNews reports whether a knock of type t carries the news of the
// own graph and the substitution of the root in progress: the probes,
// the knocks between siblings, graph_news, sent as soon as the own graph
// gains an item, and root_rotate, sent until a contact confirms the
// substitution.
func carriesNews(t string) bool {
	switch t {
	case "probe_ping", "probe_ack", "device_sync", "device_sync_ack", "graph_news", "root_rotate":
		return true
	}
	return false
}

// renewModelLocked renews this device's certificate in the own graph when
// the latest renewal is older than renewEvery.
func (ks *Keystore) renewModelLocked(rootID keymodel.KeyID, me *keymodel.DeviceKey, now time.Time) {
	if ks.ModelRenewal != nil && ks.ModelRenewal.Root == rootID && ks.ModelRenewal.Device == me.ID() &&
		now.Unix()-ks.ModelRenewal.Written < int64(renewEvery/time.Second) {
		return
	}
	t := now.Unix()
	r := keymodel.NewRenewal(rootID, me, t, t+keymodel.MaxRenewal)
	ks.ModelRenewal = &r
	if ks.ModelGraph != nil {
		g := ks.ModelGraph.Clone()
		if g != nil && g.AddRenewal(r, t) == nil {
			ks.ModelGraph = g
		}
	}
}

// tagIndexLocked returns the tags this device accepts: the roots of its
// own identity and of every contact, and the valid devices of their
// graphs.
func (ks *Keystore) tagIndexLocked(me *keymodel.DeviceKey, now int64) *keymodel.TagIndex {
	ix := keymodel.NewTagIndex(me)
	add := func(root *keymodel.RootPub, g *keymodel.Graph) {
		if root == nil || g == nil {
			return
		}
		_ = ix.AddRoot(*root)
		// Devices to confirm too: their knocks reach OpenKnock, which
		// lets through only what such a device may bring.
		for id, st := range g.States(now) {
			if st != keymodel.Valid && st != keymodel.Contested && st != keymodel.ToConfirm {
				continue
			}
			p, _ := g.Device(id)
			_ = ix.AddDevice(root.ID(), p)
		}
	}
	if r, err := ks.rootPubLocked(); err == nil {
		pub := r
		add(&pub, ks.ModelGraph)
	}
	for i := range ks.Contacts {
		// The old graph first: a device in both graphs keeps the new
		// root as its owner (the later entry for a tag wins).
		add(ks.Contacts[i].ModelOldRoot, ks.Contacts[i].ModelOldGraph)
		add(ks.Contacts[i].ModelRoot, ks.Contacts[i].ModelGraph)
	}
	// Members of an open room that are not contacts: their device only,
	// for the knocks reporting a member in danger.
	for _, list := range ks.roomMembers {
		for _, rm := range list {
			_ = ix.AddDevice(rm.root.ID(), rm.device)
		}
	}
	return ix
}

// OpenKnock opens a knock received by this device: checks its tag, its
// sender, and that the sender is a valid device of its identity after
// adding the certificates and renewal it carries. The identity and device
// fields of the payload are set from the checked sender, never taken as
// declared. changed reports that the keystore changed and needs saving.
func (ks *Keystore) OpenKnock(body []byte) (kp shared.KnockPayload, changed bool, err error) {
	var raw shared.KnockEnvelope
	if err := json.Unmarshal(body, &raw); err != nil {
		return kp, false, err
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return kp, false, err
	}
	now := time.Now().UTC().Unix()
	key := knockKey(raw)
	if ks.seenKnockLocked(key, now) {
		return kp, false, ErrKnockReplay
	}
	opened, err := ks.tagIndexLocked(me, now).Open(keymodel.KnockEnvelope{Tag: raw.Tag, Payload: raw.Payload})
	if err != nil {
		return kp, false, err
	}
	ks.noteKnockLocked(key, now)
	fresh := knockFresh(opened.Ts, now)
	var g *keymodel.Graph
	var ownerPub []byte
	idx := -1
	// viaOld: a contact's knock under the root this identity already
	// replaced for it (the contact has not received the confirmation
	// yet); checked against the old graph, which alone it updates.
	viaOld := false
	if r, rerr := ks.rootPubLocked(); rerr == nil && r.ID() == opened.Match.Owner {
		g, ownerPub = ks.ModelGraph, ks.IdentityPubKey()
	} else {
		for i := range ks.Contacts {
			c := &ks.Contacts[i]
			if c.ModelRoot != nil && c.ModelRoot.ID() == opened.Match.Owner {
				g, ownerPub, idx = c.ModelGraph, c.IdentityPub, i
				break
			}
			if c.ModelOldRoot != nil && c.ModelOldGraph != nil && c.ModelOldRoot.ID() == opened.Match.Owner {
				g, ownerPub, idx, viaOld = c.ModelOldGraph, c.IdentityPub, i, true
				break
			}
		}
	}
	if g == nil {
		if opened.Match.ByRoot {
			return kp, false, ErrKnockOwner
		}
		kp, err = ks.openRoomMemberKnockLocked(opened)
		if err == nil && !fresh {
			return shared.KnockPayload{}, false, ErrKnockStale
		}
		return kp, false, err
	}
	if len(opened.Chain) > 0 || opened.Renewal != nil || !opened.News.Empty() {
		ng := g.Clone()
		if ng == nil {
			return kp, false, ErrKnockDevice
		}
		mergeCerts(ng, opened.Chain, now)
		if opened.Renewal != nil {
			if err := ng.AddRenewal(*opened.Renewal, now); err == keymodel.ErrClock && idx >= 0 {
				ks.noteClockRefusedLocked(ownerPub, opened.Renewal.Written-now)
			}
		}
		// News is kept even when it leaves the sender not valid: the
		// rescue pod of a destroyed device delivers its revocation.
		newsChanged := ng.ApplyNews(opened.News)
		st, _ := ng.State(opened.From.ID(), now)
		valid := st == keymodel.Valid || st == keymodel.Contested || ownToConfirmSync(idx, st, opened.Body) || selfProbeOfMine(idx, opened.From.ID(), me.ID(), opened.Body)
		// A contact's device to confirm that no valid device introduced
		// (a restore with every other device lost) is kept, at most
		// maxContactToConfirm of them, so the user can confirm it out of
		// band.
		keep := !valid && idx >= 0 && st == keymodel.ToConfirm && countToConfirm(ng, now) <= maxContactToConfirm
		if !valid && !newsChanged && !keep {
			return kp, ks.takeSubstitutionLocked(idx, opened, now, &ownerPub), ErrKnockDevice
		}
		known := g
		g, changed = ng, true
		if viaOld {
			ks.Contacts[idx].ModelOldGraph = ng
		} else if idx >= 0 {
			ks.Contacts[idx].ModelGraph = ng
		} else {
			ks.ModelGraph = ng
		}
		if !valid {
			if keep && ks.OnContactToConfirm != nil && !knownDevice(known, opened.From.ID()) {
				cb, name := ks.OnContactToConfirm, ks.Contacts[idx].DisplayName()
				go cb(name, append([]byte(nil), ownerPub...))
			}
			if keep {
				if err := json.Unmarshal(opened.Body, &kp); err == nil && kp.Type == "probe_ping" && fresh {
					kp.FromIdentityPub = append([]byte(nil), ownerPub...)
					kp.DevicePub = append([]byte(nil), opened.From.Sign.Ed...)
					return kp, true, ErrKnockToConfirm
				}
				kp = shared.KnockPayload{}
			}
			ks.takeSubstitutionLocked(idx, opened, now, &ownerPub)
			return kp, true, ErrKnockDevice
		}
	} else if st, _ := g.State(opened.From.ID(), now); st != keymodel.Valid && st != keymodel.Contested && !ownToConfirmSync(idx, st, opened.Body) && !selfProbeOfMine(idx, opened.From.ID(), me.ID(), opened.Body) {
		return kp, ks.takeSubstitutionLocked(idx, opened, now, &ownerPub), ErrKnockDevice
	}
	// A knock under the contact's new root that no longer carries the
	// substitution: the contact has the confirmation, the old root is no
	// longer accepted. (A device in both graphs is matched to the new
	// root even while the contact still sends the substitution.)
	if idx >= 0 && !viaOld && opened.Substitution == nil && ks.Contacts[idx].ModelOldRoot != nil {
		ks.Contacts[idx].ModelOldRoot, ks.Contacts[idx].ModelOldGraph = nil, nil
		changed = true
	}
	if idx >= 0 && opened.Forward != nil {
		ks.restoreHeard = true
		if ks.applyForwardLocked(*opened.Forward, now) {
			changed = true
		}
	}
	if opened.Substitution != nil {
		if idx >= 0 {
			if ks.takeSubstitutionLocked(idx, opened, now, &ownerPub) {
				changed = true
			}
		} else if ks.ModelSubstitution != nil && ks.ModelOldGraph != nil {
			sub := *ks.ModelSubstitution
			sub.Endorsements = append([]keymodel.Endorsement(nil), sub.Endorsements...)
			if sub.Merge(*opened.Substitution, ks.ModelOldGraph) {
				ks.ModelSubstitution = &sub
				changed = true
			}
		}
	}
	if ks.ModelKnownBy == nil {
		ks.ModelKnownBy = map[string]bool{}
	}
	if k := opened.From.ID().String(); !ks.ModelKnownBy[k] {
		ks.ModelKnownBy[k] = true
		changed = true
	}
	if !fresh {
		return shared.KnockPayload{}, changed, ErrKnockStale
	}
	if err := json.Unmarshal(opened.Body, &kp); err != nil {
		return shared.KnockPayload{}, changed, err
	}
	kp.FromIdentityPub = append([]byte(nil), ownerPub...)
	kp.DevicePub = append([]byte(nil), opened.From.Sign.Ed...)
	return kp, changed, nil
}

// mergeCerts adds to g the certificates it does not know and the
// endorsements of the ones it knows. A second pass keeps the endorsements
// by devices that come later in certs than the device they endorse.
func mergeCerts(g *keymodel.Graph, certs []keymodel.DeviceCert, now int64) bool {
	changed := false
	for range 2 {
		if mergeCertsOnce(g, certs, now) {
			changed = true
		}
	}
	return changed
}

// mergeCertsOnce is one pass of mergeCerts.
func mergeCertsOnce(g *keymodel.Graph, certs []keymodel.DeviceCert, now int64) bool {
	changed := false
	for _, c := range certs {
		id := c.Device.ID()
		if _, ok := g.Device(id); !ok {
			if g.AddDevice(c, now) == nil {
				changed = true
			}
			continue
		}
		if g.AddRootSig(c) {
			changed = true
		}
		known, _ := g.Cert(id)
		for _, e := range c.Endorsements {
			before := len(known.Endorsements)
			if g.AddEndorsement(id, e) == nil {
				if k, _ := g.Cert(id); len(k.Endorsements) > before {
					changed = true
				}
			}
		}
	}
	return changed
}

// mergeSiblingCertsLocked takes into the own graph the certificates of
// the identity rec, a sibling's record of itself, carries; it endorses
// nothing, and keeps its signed view of the valid devices.
func (ks *Keystore) mergeSiblingCertsLocked(rec DeviceRecord) bool {
	if ks.ModelGraph == nil || rec.ModelDevice == nil {
		return false
	}
	root, err := ks.rootPubLocked()
	if err != nil {
		return false
	}
	ks.keepValidViewLocked(rec, root.ID())
	g := ks.ModelGraph.Clone()
	if g == nil {
		return false
	}
	var own []keymodel.DeviceCert
	for _, c := range rec.ModelCerts {
		if c.Root == root.ID() {
			own = append(own, c)
		}
	}
	if !mergeCerts(g, own, time.Now().UTC().Unix()) {
		return false
	}
	ks.ModelGraph = g
	return true
}

// MergeSiblingCerts is mergeSiblingCertsLocked for a record of a sibling
// valid in the network: its certificates only, never a confirmation.
func (ks *Keystore) MergeSiblingCerts(rec DeviceRecord) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.mergeSiblingCertsLocked(rec)
}

// EndorseSiblingDevice signs, with this device's key for the identity,
// the confirmation of the device sibling (its DeviceID in the network)
// has for the identity, when the identity holds its record bound to the
// sibling's file device (bc), checked now: called only for a sibling
// confirmed with the code shown on its screen.
func (ks *Keystore) EndorseSiblingDevice(sibling []byte, bc *BindingCheck) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i := range ks.KnownDevices {
		if bytes.Equal(ks.KnownDevices[i].DeviceID, sibling) && bc.holds(ks.KnownDevices[i], ks.ModelGraph) {
			return ks.endorseDeviceRecordLocked(ks.KnownDevices[i])
		}
	}
	return false
}

// SiblingIdentityState returns the state in the own graph of the device
// that sibling, a DeviceID of the sibling network, has for the identity;
// false when the identity holds no such device.
func (ks *Keystore) SiblingIdentityState(sibling []byte) (keymodel.State, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return 0, false
	}
	for _, rec := range ks.KnownDevices {
		if bytes.Equal(rec.DeviceID, sibling) && rec.ModelDevice != nil {
			return ks.ModelGraph.State(rec.ModelDevice.ID(), time.Now().UTC().Unix())
		}
	}
	return 0, false
}

// EndorseDeviceRecord is endorseDeviceRecordLocked for rec, the record
// of a device confirmed with the code shown on its screen.
func (ks *Keystore) EndorseDeviceRecord(rec DeviceRecord) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.endorseDeviceRecordLocked(rec)
}

// endorseDeviceRecordLocked takes the certificates of the identity rec
// carries and signs the confirmation of its device when it is still to
// confirm. A device that lost its confirmation by a seized device is
// confirmed again only one by one (reconfirmDue).
func (ks *Keystore) endorseDeviceRecordLocked(rec DeviceRecord) bool {
	if ks.ModelGraph == nil || rec.ModelDevice == nil {
		return false
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return false
	}
	changed := ks.mergeSiblingCertsLocked(rec)
	now := time.Now().UTC().Unix()
	g := ks.ModelGraph.Clone()
	target := rec.ModelDevice.ID()
	if st, ok := g.State(target, now); ok && st == keymodel.ToConfirm && target != me.ID() && !reconfirmDue(g, target, now) {
		if c, ok := g.Cert(target); ok {
			c.Endorse(me)
			if g.AddEndorsement(target, c.Endorsements[len(c.Endorsements)-1]) == nil {
				ks.ModelGraph = g
				ks.decideLocked(target)
				changed = true
			}
		}
	}
	return changed
}

// ownCertsLocked returns every certificate of the own graph, in order.
func (ks *Keystore) ownCertsLocked() []keymodel.DeviceCert {
	return certsOf(ks.ModelGraph)
}

// certsOf returns the certificates of g in topological order.
func certsOf(g *keymodel.Graph) []keymodel.DeviceCert {
	if g == nil {
		return nil
	}
	var out []keymodel.DeviceCert
	for _, id := range g.Devices() {
		c, _ := g.Cert(id)
		out = append(out, c)
	}
	return out
}

// mergeContactGraphLocked merges into contact i the graph of the same
// contact as a sibling sees it.
func (ks *Keystore) mergeContactGraphLocked(i int, inc Contact) bool {
	ex := &ks.Contacts[i]
	if inc.ModelRoot == nil || inc.ModelGraph == nil {
		return false
	}
	if ex.ModelRoot == nil || ex.ModelGraph == nil {
		root := *inc.ModelRoot
		ex.ModelRoot, ex.ModelGraph = &root, inc.ModelGraph.Clone()
		return ex.ModelGraph != nil
	}
	if ex.ModelRoot.ID() != inc.ModelRoot.ID() {
		return false
	}
	var certs []keymodel.DeviceCert
	for _, id := range inc.ModelGraph.Devices() {
		c, _ := inc.ModelGraph.Cert(id)
		certs = append(certs, c)
	}
	g := ex.ModelGraph.Clone()
	if g == nil || !mergeCerts(g, certs, time.Now().UTC().Unix()) {
		return false
	}
	ex.ModelGraph = g
	return true
}

// DeviceKeys is this device's key for the identity as the local server
// uses it (internal/server.Keys): it opens the knocks the device receives
// and authenticates the devices entering its rooms. OnChanged runs after
// either changed the keystore, to save it. OnToConfirm delivers the
// answer to a probe of a contact's device to confirm.
type DeviceKeys struct {
	KS          *Keystore
	OnChanged   func()
	OnToConfirm func(KnockTarget)
}

// Open opens one knock.
func (o DeviceKeys) Open(body []byte) (shared.KnockPayload, error) {
	kp, changed, err := o.KS.OpenKnock(body)
	if changed && o.OnChanged != nil {
		o.OnChanged()
	}
	if errors.Is(err, ErrKnockToConfirm) {
		if o.OnToConfirm != nil {
			if t, ok := o.KS.ToConfirmReply(kp); ok {
				go o.OnToConfirm(t)
			}
		}
		err = ErrKnockDevice
	}
	if errors.Is(err, keymodel.ErrKnockTag) || errors.Is(err, ErrKnockDevice) || errors.Is(err, ErrKnockOwner) || errors.Is(err, ErrKnockReplay) || errors.Is(err, ErrKnockStale) {
		return kp, fmt.Errorf("%w: %v", shared.ErrKnockUnknown, err)
	}
	return kp, err
}

// Undelivered forgets the knock body, opened but not delivered: its
// sender's retry is accepted (Keystore.ForgetKnock).
func (o DeviceKeys) Undelivered(body []byte) {
	o.KS.ForgetKnock(body)
}

// OwnTag reports whether tag comes from a device of this same identity.
func (o DeviceKeys) OwnTag(tag []byte) bool {
	return o.KS.IsOwnKnockTag(tag)
}

// IsOwnKnockTag reports whether tag is the tag of a device of this
// identity, known or not yet, toward this device.
func (ks *Keystore) IsOwnKnockTag(tag []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return false
	}
	root, err := ks.rootPubLocked()
	if err != nil {
		return false
	}
	ix := keymodel.NewTagIndex(me)
	_ = ix.AddRoot(root)
	if ks.ModelGraph != nil {
		for id, st := range ks.ModelGraph.States(time.Now().UTC().Unix()) {
			if st == keymodel.Valid || st == keymodel.Contested {
				p, _ := ks.ModelGraph.Device(id)
				_ = ix.AddDevice(root.ID(), p)
			}
		}
	}
	m, ok := ix.Lookup(tag)
	return ok && m.Owner == root.ID()
}

// CardOf returns the encoded card of identity pub: this identity's own
// (this device showing it) for an empty pub or its own, a contact's as
// this identity knows it otherwise (its root and the certificates of its
// graph, shown by its last valid device). Empty when none can be built.
func (ks *Keystore) CardOf(pub []byte) string {
	if len(pub) == 0 || bytes.Equal(pub, ks.IdentityPubKey()) {
		c, err := ks.OwnCard()
		if err != nil {
			return ""
		}
		s, _ := c.Encode()
		return s
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i := range ks.Contacts {
		c := &ks.Contacts[i]
		if !bytes.Equal(c.IdentityPub, pub) || c.ModelRoot == nil || c.ModelGraph == nil {
			continue
		}
		now := time.Now().UTC().Unix()
		var shown keymodel.KeyID
		for _, id := range c.ModelGraph.Devices() {
			if c.ModelGraph.Active(id, now) {
				shown = id
			}
		}
		if shown.IsZero() {
			return ""
		}
		return encodeCard(*c.ModelRoot, c.ModelGraph, shown, c.IdentityPub, c.MLKEMPub, c.MLDSAPub)
	}
	return ""
}

// ownToConfirmSync reports whether a knock from a device of the own
// identity still to confirm may be opened: only its device_sync, which
// introduces it to the sibling network; what it carries beyond its
// network entries is taken only once the network holds it valid.
// selfProbeOfMine reports whether a knock of this identity (idx < 0) is
// the self_probe this very device sent to its own address: it checks only
// that the address is reachable, so it counts whatever the state of this
// device in the graph (a device still to confirm is reachable too). Only
// this device's key can sign it.
func selfProbeOfMine(idx int, from, me keymodel.KeyID, body []byte) bool {
	if idx >= 0 || from != me {
		return false
	}
	var kp shared.KnockPayload
	return json.Unmarshal(body, &kp) == nil && kp.Type == "self_probe"
}

func ownToConfirmSync(idx int, st keymodel.State, body []byte) bool {
	if idx >= 0 || st != keymodel.ToConfirm {
		return false
	}
	var kp shared.KnockPayload
	return json.Unmarshal(body, &kp) == nil && kp.Type == "device_sync"
}

// servicePub holds the public keys of an identity's hidden service on
// this device: the device key's signing and X25519 halves.
type servicePub struct {
	Sign []byte
	X    []byte
}

func (ks *Keystore) modelServicePub() servicePub {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	p := ks.modelDevicePubLocked()
	if p == nil {
		return servicePub{}
	}
	return servicePub{Sign: append([]byte(nil), p.Sign.Ed...), X: append([]byte(nil), p.EncX...)}
}

// maxContactToConfirm is how many devices to confirm, that no valid
// device introduced, a contact's graph keeps.
const maxContactToConfirm = 3

// countToConfirm counts the devices to confirm in g.
func countToConfirm(g *keymodel.Graph, now int64) int {
	n := 0
	for _, st := range g.States(now) {
		if st == keymodel.ToConfirm {
			n++
		}
	}
	return n
}

// ToConfirmReply seals the probe_ack answering kp, a probe from a
// contact's device to confirm (ErrKnockToConfirm): it carries what this
// device knows of the contact's identity, so a device restored with no
// other device left learns the identity's devices.
func (ks *Keystore) ToConfirmReply(kp shared.KnockPayload) (KnockTarget, bool) {
	ks.mu.Lock()
	var addr string
	if g, _ := ks.graphOfLocked(kp.FromIdentityPub); g != nil {
		for _, id := range g.Devices() {
			if p, _ := g.Device(id); bytes.Equal(p.Sign.Ed, kp.DevicePub) {
				addr = ks.deviceAddressLocked(p)
				break
			}
		}
	}
	username, pub := ks.Username, ks.IdentityPubKey()
	ks.mu.Unlock()
	if addr == "" {
		return KnockTarget{}, false
	}
	knock, err := ks.SealKnockTo(kp.FromIdentityPub, addr, shared.KnockPayload{Type: "probe_ack", FromUsername: username, FromIdentityPub: pub, Now: time.Now().UTC().Unix()})
	if err != nil {
		return KnockTarget{}, false
	}
	return KnockTarget{Address: addr, Knock: knock}, true
}

// knownDevice reports whether g holds device id.
func knownDevice(g *keymodel.Graph, id keymodel.KeyID) bool {
	_, ok := g.Device(id)
	return ok
}

// takeSubstitutionLocked takes the substitution of contact idx's root
// the knock carries, whoever of the contact's devices sent it: it holds
// its own signatures and, without enough of them, waits for the
// out-of-band choice. ownerPub becomes the contact's new identity key
// once applied. Reports whether the keystore changed.
func (ks *Keystore) takeSubstitutionLocked(idx int, opened keymodel.OpenedKnock, now int64, ownerPub *[]byte) bool {
	if idx < 0 || opened.Substitution == nil {
		return false
	}
	changed, change := ks.takeContactSubstitutionLocked(idx, *opened.Substitution, now)
	if change != nil {
		if change.NewPub != nil {
			*ownerPub = change.NewPub
		}
		if ks.OnContactRoot != nil {
			cb, ch := ks.OnContactRoot, *change
			go cb(ch)
		}
	}
	return changed
}
