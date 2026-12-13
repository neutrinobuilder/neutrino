package keystore

import (
	"bytes"
	"slices"
	"time"

	"neutrino/internal/keymodel"
)

// ownValidViewLocked returns this device's signed view of the devices
// of the identity it holds valid (valid or contested), nil without a
// device key for the identity. The view is signed again only when the
// list changes, with a time later than the previous one, so that the
// record carrying it stays the same while the list does.
func (ks *Keystore) ownValidViewLocked() *keymodel.ValidView {
	if ks.ModelGraph == nil {
		return nil
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return nil
	}
	root, err := ks.rootPubLocked()
	if err != nil {
		return nil
	}
	now := time.Now().UTC().Unix()
	var valid []keymodel.KeyID
	for _, id := range ks.ModelGraph.Devices() {
		if st, _ := ks.ModelGraph.State(id, now); st == keymodel.Valid || st == keymodel.Contested {
			valid = append(valid, id)
		}
	}
	if v := ks.ownValidView; v != nil && slices.Equal(v.Valid, valid) && v.Verify(root.ID(), me.Public()) {
		return cloneValidView(*v)
	}
	if v := ks.ownValidView; v != nil && now <= v.Ts {
		now = v.Ts + 1
	}
	v := keymodel.NewValidView(root.ID(), me, valid, now)
	ks.ownValidView = &v
	return cloneValidView(v)
}

// cloneValidView returns a copy of v sharing no memory with it.
func cloneValidView(v keymodel.ValidView) *keymodel.ValidView {
	v.Valid = slices.Clone(v.Valid)
	v.Sig = keymodel.HybridSig{Ed: slices.Clone(v.Sig.Ed), MLDSA: slices.Clone(v.Sig.MLDSA)}
	return &v
}

// keepValidViewLocked keeps the view rec carries when it verifies as
// signed by rec's device for this identity and is later than the one
// held.
func (ks *Keystore) keepValidViewLocked(rec DeviceRecord, root keymodel.KeyID) {
	if rec.ModelValid == nil || rec.ModelDevice == nil {
		return
	}
	if !rec.ModelValid.Verify(root, *rec.ModelDevice) {
		return
	}
	id := rec.ModelDevice.ID()
	if old, ok := ks.validViews[id]; ok && old.Ts >= rec.ModelValid.Ts {
		return
	}
	if ks.validViews == nil {
		ks.validViews = map[keymodel.KeyID]keymodel.ValidView{}
	}
	ks.validViews[id] = *rec.ModelValid
}

// ConfirmHintFor reports whether sibling, a device of the identity to
// confirm here, is held valid by every device valid here other than
// this one and sibling, and there is at least one: each of them said so
// in its signed view. A single stolen device among them cannot make it
// true for a device of its own while another valid device says nothing
// of it.
func (ks *Keystore) ConfirmHintFor(sibling []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return false
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return false
	}
	var target keymodel.KeyID
	found := false
	for _, rec := range ks.KnownDevices {
		if bytes.Equal(rec.DeviceID, sibling) && rec.ModelDevice != nil {
			target, found = rec.ModelDevice.ID(), true
			break
		}
	}
	if !found {
		return false
	}
	now := time.Now().UTC().Unix()
	if st, _ := ks.ModelGraph.State(target, now); st != keymodel.ToConfirm {
		return false
	}
	vouchers := 0
	for _, id := range ks.ModelGraph.Devices() {
		if id == me.ID() || id == target {
			continue
		}
		if st, _ := ks.ModelGraph.State(id, now); st != keymodel.Valid && st != keymodel.Contested {
			continue
		}
		v, ok := ks.validViews[id]
		if !ok || !v.Holds(target) {
			return false
		}
		vouchers++
	}
	return vouchers > 0
}
