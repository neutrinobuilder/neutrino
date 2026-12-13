package keystore

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/transport"
)

// TestConfirmHintBackupSiblings: a1 is the original device, a2 and a3
// were born from the same backup of a1; a1 confirmed a2 while knowing
// only itself, a3 learned of a2 after itself, so a2 is to confirm on a3
// only. a3 suggests confirming it once a1, the only other device valid
// there, says in its signed view that it holds a2 valid; a view changed
// on the way is ignored.
func TestConfirmHintBackupSiblings(t *testing.T) {
	a1, _ := New("alice")
	words, _ := a1.Mnemonic()
	data, err := a1.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	a3, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*Keystore{a1, a2, a3} {
		ks.SetNetKind(transport.KindTor)
	}
	d2, _ := a2.ModelDevice()
	early := a1.OwnDeviceRecord()
	a1.AppendKnownDevice(a2.OwnDeviceRecord())
	a1.EndorseDeviceRecord(a2.OwnDeviceRecord())
	a3.AppendKnownDevice(a1.OwnDeviceRecord())
	a3.AppendKnownDevice(a2.OwnDeviceRecord())

	// A view of a1 taken before it knew a2, changed to list a2.
	early.ModelValid.Valid = append(early.ModelValid.Valid, d2.ID())
	early.ModelCerts = a1.OwnDeviceRecord().ModelCerts
	a3.MergeSiblingCerts(early)
	now := time.Now().UTC().Unix()
	if st, _ := a3.ModelOwnGraph().State(d2.ID(), now); st != keymodel.ToConfirm {
		t.Fatalf("a2 on a3: %v, want to confirm", st)
	}
	if a3.ConfirmHintFor(a2.DeviceID) {
		t.Fatal("hint from a view changed on the way")
	}

	a3.MergeSiblingCerts(a1.OwnDeviceRecord())
	if !a3.ConfirmHintFor(a2.DeviceID) {
		t.Fatal("no hint although a1, the only other valid device, holds a2 valid")
	}
	if st, _ := a1.ModelOwnGraph().State(d2.ID(), now); st != keymodel.Valid {
		t.Fatalf("a2 on a1: %v", st)
	}
	if a1.ConfirmHintFor(a2.DeviceID) {
		t.Fatal("hint for a device already valid")
	}
}

// TestOwnValidViewStable: the record a device sends of itself carries
// the same signed view while its list of valid devices stays the same,
// so the identity state sent to the siblings does not change at every
// check; a new valid device brings a view signed later.
func TestOwnValidViewStable(t *testing.T) {
	a1, _ := New("alice")
	words, _ := a1.Mnemonic()
	data, err := a1.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*Keystore{a1, a2} {
		ks.SetNetKind(transport.KindTor)
	}
	first := a1.OwnDeviceRecord()
	time.Sleep(1100 * time.Millisecond)
	second := a1.OwnDeviceRecord()
	r1, _ := json.Marshal(first)
	r2, _ := json.Marshal(second)
	if !bytes.Equal(r1, r2) {
		t.Fatal("own record changed with the same valid devices")
	}

	second.ModelValid.Valid = append(second.ModelValid.Valid, keymodel.KeyID{})
	if r3, _ := json.Marshal(a1.OwnDeviceRecord()); !bytes.Equal(r1, r3) {
		t.Fatal("a change to a returned view reached the held one")
	}

	a1.AppendKnownDevice(a2.OwnDeviceRecord())
	a1.EndorseDeviceRecord(a2.OwnDeviceRecord())
	third := a1.OwnDeviceRecord()
	d2, _ := a2.ModelDevice()
	if !third.ModelValid.Holds(d2.ID()) {
		t.Fatal("new valid device missing from the view")
	}
	if third.ModelValid.Ts <= first.ModelValid.Ts {
		t.Fatalf("view ts %d not later than %d", third.ModelValid.Ts, first.ModelValid.Ts)
	}
}
