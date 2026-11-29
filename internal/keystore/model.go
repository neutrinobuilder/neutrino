package keystore

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"neutrino/internal/keymodel"
)

// errNoRootSeed is returned when the identity key cannot give the root
// seed.
var errNoRootSeed = errors.New("keystore: identity key too short for the root seed")

// ModelRoot returns the identity root of the key model, derived from the
// same 32-byte seed the 24 words encode, so the words alone rebuild it.
func (ks *Keystore) ModelRoot() (*keymodel.RootKey, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.modelRootLocked()
}

func (ks *Keystore) modelRootLocked() (*keymodel.RootKey, error) {
	if len(ks.ModelRootSeed) == 32 {
		return keymodel.RootFromSeed(ks.ModelRootSeed)
	}
	if len(ks.IdentityKey) < 32 {
		return nil, errNoRootSeed
	}
	return keymodel.RootFromSeed(ks.IdentityKey[:32])
}

// ModelDevice returns this device's key for the identity.
func (ks *Keystore) ModelDevice() (*keymodel.DeviceKey, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
}

// ModelOwnGraph returns the identity's own device graph.
func (ks *Keystore) ModelOwnGraph() *keymodel.Graph {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.ModelGraph
}

// EnsureModel creates what the key model needs and is still missing: the
// root seed, this device's key for the identity, and the identity's own
// device graph with this device in it. A device born from a backup finds the origin's graph and
// enters it certified by the root alone: it stays to confirm until its
// siblings endorse it. It reports whether anything changed.
func (ks *Keystore) EnsureModel(now time.Time) (bool, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.ensureModelLocked(now.UTC().Unix())
}

func (ks *Keystore) ensureModelLocked(now int64) (bool, error) {
	if len(ks.IdentityKey) < 32 {
		// No identity key yet (a keystore being built): nothing to
		// derive the root from.
		return false, nil
	}
	changed := false
	if len(ks.ModelRootSeed) != 32 {
		ks.ModelRootSeed = append([]byte(nil), ks.IdentityKey[:32]...)
		changed = true
	}
	root, err := ks.modelRootLocked()
	if err != nil {
		return false, err
	}
	dev, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		if dev, err = keymodel.GenerateDeviceKey(); err != nil {
			return false, err
		}
		ks.ModelDeviceKey = dev.Bytes()
		changed = true
	}
	// The device key of the previous protocol is the signing half of the
	// model's device key, so that every device-level record names the
	// same device.
	if edPriv := dev.Signer().Ed25519(); !bytes.Equal(ks.DevicePriv, edPriv) {
		ks.DevicePriv = append([]byte(nil), edPriv...)
		ks.DevicePub = append([]byte(nil), edPriv.Public().(ed25519.PublicKey)...)
		changed = true
	}
	if ks.ModelGraph == nil || ks.ModelGraph.Root().ID() != root.ID() {
		ks.ModelGraph = keymodel.NewGraph(root.Public(), keymodel.Threshold(1))
		changed = true
	}
	if _, ok := ks.ModelGraph.Device(dev.ID()); !ok {
		if err := ks.ModelGraph.AddDevice(keymodel.IssueCert(root, dev.Public(), now), now); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// resetModelDevice drops this device's key, for a keystore that is about
// to become another device (a restore from a backup).
func (ks *Keystore) resetModelDevice() {
	ks.ModelDeviceKey = nil
}

func (ks *Keystore) modelDevicePubLocked() *keymodel.DevicePub {
	dev, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return nil
	}
	p := dev.Public()
	return &p
}

// DeviceCounts counts the devices of a contact by their state in this
// identity's graph of the contact. Ready counts the devices that can be
// reached and let in a room now: valid or contested. Root is the last 8
// hex digits of the ID of the contact's identity root, empty while its
// root is unknown.
type DeviceCounts struct {
	Revoked, Contested, Ready, Total int
	Root                             string
}

// ContactDeviceCounts returns how many devices of contact pub are
// revoked and contested in this identity's graph of the contact, and
// how many it knows.
func (ks *Keystore) ContactDeviceCounts(pub []byte) DeviceCounts {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	var out DeviceCounts
	idx := ks.findContactIdxByPubLocked(pub)
	if idx < 0 {
		return out
	}
	out.Root = ks.Contacts[idx].RootTag()
	if ks.Contacts[idx].ModelGraph == nil {
		return out
	}
	for _, st := range ks.Contacts[idx].ModelGraph.States(time.Now().UTC().Unix()) {
		out.Total++
		switch st {
		case keymodel.Revoked:
			out.Revoked++
		case keymodel.Contested:
			out.Contested++
			out.Ready++
		case keymodel.Valid:
			out.Ready++
		}
	}
	return out
}
