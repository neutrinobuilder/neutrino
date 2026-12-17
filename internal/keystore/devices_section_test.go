// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package keystore

import (
	"bytes"
	"crypto/ed25519"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newDevicesTestFile(t *testing.T) (string, *UnlockedSlot) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keystore")
	real, err := New("alice")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	real.SetDeviceLabel("laptop")
	duress, err := New("alice-decoy")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	duress.SetDeviceLabel("laptop")
	u, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	return path, u
}

func TestDevicesSectionSharedByRealIdentities(t *testing.T) {
	path, u := newDevicesTestFile(t)
	d, ok := u.Devices()
	if !ok {
		t.Fatal("Devices: want ok for a real identity")
	}
	if !bytes.Equal(d.DeviceID, u.Identity.DeviceID) || d.DeviceLabel != "laptop" {
		t.Fatalf("section DeviceID/label = %x/%q, identity %x", d.DeviceID, d.DeviceLabel, u.Identity.DeviceID)
	}
	if _, ok := d.DevicePub(); !ok || !d.NetKey.Valid() {
		t.Fatal("device keys missing")
	}

	second, err := New("bob")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := u.AddRealIdentity("second-secret", "net-secret", second); err != nil {
		t.Fatalf("AddRealIdentity: %v", err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatalf("SaveSlot: %v", err)
	}
	u2, ok, err := LoadAndUnlock(path, "pf", "second-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (second): ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(u2.Identity.DeviceID, d.DeviceID) || u2.Identity.DeviceLabel != "laptop" {
		t.Fatalf("second identity DeviceID/label = %x/%q, want %x/laptop", u2.Identity.DeviceID, u2.Identity.DeviceLabel, d.DeviceID)
	}
}

func TestDevicesSectionNotReachableFromDuress(t *testing.T) {
	path, _ := newDevicesTestFile(t)
	u, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (duress): ok=%v err=%v", ok, err)
	}
	if u.hasDevicesKey() {
		t.Fatal("duress session must not hold K_devices")
	}
	if _, ok := u.Devices(); ok {
		t.Fatal("Devices: want !ok for duress")
	}
}

func TestRealSlotDoesNotStoreFileLevelFields(t *testing.T) {
	path, u := newDevicesTestFile(t)
	c, err := ReadSlotContainer(path)
	if err != nil {
		t.Fatalf("ReadSlotContainer: %v", err)
	}
	plain, err := openSlotContent(c.Slots[u.Idx], u.ki.bytes())
	if err != nil {
		t.Fatalf("openSlotContent: %v", err)
	}
	if strings.Contains(string(plain), `"device_id"`) || strings.Contains(string(plain), `"device_label"`) {
		t.Fatal("a real slot must not carry device_id/device_label")
	}
}

func TestSaveDeviceLabelUpdatesSectionAndDuress(t *testing.T) {
	path, u := newDevicesTestFile(t)
	if err := u.SaveDeviceLabel(path, "desk"); err != nil {
		t.Fatalf("SaveDeviceLabel: %v", err)
	}
	real, ok, err := LoadAndUnlock(path, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (real): ok=%v err=%v", ok, err)
	}
	if real.Identity.DeviceLabel != "desk" {
		t.Fatalf("real label = %q, want desk", real.Identity.DeviceLabel)
	}
	duress, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (duress): ok=%v err=%v", ok, err)
	}
	if duress.Identity.DeviceLabel != "desk" {
		t.Fatalf("duress label = %q, want desk", duress.Identity.DeviceLabel)
	}
}

// TestSaveDeviceLabelNeverEmpty: the name is trimmed, and an empty one is
// refused, leaving the current name in place.
func TestSaveDeviceLabelNeverEmpty(t *testing.T) {
	path, u := newDevicesTestFile(t)
	if err := u.SaveDeviceLabel(path, "  desk  "); err != nil {
		t.Fatalf("SaveDeviceLabel: %v", err)
	}
	for _, empty := range []string{"", "   "} {
		if err := u.SaveDeviceLabel(path, empty); err == nil {
			t.Fatalf("empty name %q accepted", empty)
		}
	}
	real, ok, err := LoadAndUnlock(path, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	if real.Identity.DeviceLabel != "desk" {
		t.Fatalf("label = %q, want desk", real.Identity.DeviceLabel)
	}
}

func TestDevicesSectionGrowsByDoubling(t *testing.T) {
	key, err := newSlotKi()
	if err != nil {
		t.Fatalf("newSlotKi: %v", err)
	}
	d, err := newDeviceSection(make([]byte, 16), strings.Repeat("x", devicesSectionInitialSize))
	if err != nil {
		t.Fatalf("newDeviceSection: %v", err)
	}
	sec, size, err := sealDevicesSection(key, d, 0)
	if err != nil {
		t.Fatalf("sealDevicesSection: %v", err)
	}
	if size != 2*devicesSectionInitialSize {
		t.Fatalf("size = %d, want %d", size, 2*devicesSectionInitialSize)
	}
	d.DeviceLabel = "short"
	_, size2, err := sealDevicesSection(key, d, size)
	if err != nil {
		t.Fatalf("sealDevicesSection: %v", err)
	}
	if size2 != size {
		t.Fatalf("size shrank from %d to %d", size, size2)
	}
	got, gotSize, err := openDevicesSection(key, sec)
	if err != nil || gotSize != size || len(got.DeviceLabel) != devicesSectionInitialSize {
		t.Fatalf("openDevicesSection: size=%d err=%v", gotSize, err)
	}
}

func TestSiblingEntriesExchange(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	pathB, b := newDevicesTestFile(t)

	entriesA, ok, err := a.SiblingSyncEntries()
	if err != nil || !ok || len(entriesA) != 1 {
		t.Fatalf("SiblingSyncEntries(A): ok=%v err=%v n=%d", ok, err, len(entriesA))
	}
	own := entriesA[0]
	if !bytes.Equal(own.DeviceID, a.Identity.DeviceID) || own.Label != "laptop" ||
		!own.Device.Valid() || !validDuress(own) || len(own.DuressPub) != ed25519.PublicKeySize || own.LastSeen.IsZero() {
		t.Fatalf("own entry incomplete: %+v", own)
	}
	duressA, ok, err := LoadAndUnlock(pathA, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (duress A): %v", err)
	}
	if svc := duressA.Identity.modelServicePub(); !bytes.Equal(own.DuressPub, svc.Sign) || !bytes.Equal(own.DuressX, svc.X) {
		t.Fatal("DuressPub/DuressX do not match the device key of A's duress identity")
	}

	if _, _, err := b.MergeSiblings(pathB, entriesA); err != nil {
		t.Fatalf("MergeSiblings(B): %v", err)
	}
	if d, _ := b.Devices(); len(d.Siblings) != 0 {
		t.Fatal("an entry endorsed by no known device was accepted")
	}
	if _, err := b.EndorseSibling(pathB, "wrong", entriesA); err == nil {
		t.Fatal("EndorseSibling accepted a wrong device network password")
	}
	if _, err := b.EndorseSibling(pathB, "net-secret", entriesA); err != nil {
		t.Fatalf("EndorseSibling(B): %v", err)
	}
	entriesB, _, err := b.SiblingSyncEntries()
	if err != nil {
		t.Fatalf("SiblingSyncEntries(B): %v", err)
	}
	if len(entriesB) != 2 || !bytes.Equal(entriesB[1].DeviceID, own.DeviceID) {
		t.Fatalf("B's list after merge: %d entries", len(entriesB))
	}

	// A never lists itself, and an older entry never replaces a newer one.
	if _, err := a.EndorseSibling(pathA, "net-secret", entriesB); err != nil {
		t.Fatalf("EndorseSibling(A): %v", err)
	}
	d, _ := a.Devices()
	if len(d.Siblings) != 1 || !bytes.Equal(d.Siblings[0].DeviceID, b.Identity.DeviceID) {
		t.Fatalf("A's siblings: %+v", d.Siblings)
	}
	stale := entriesB[0]
	stale.Label = "old"
	stale.LastSeen = stale.LastSeen.Add(-time.Hour)
	if _, _, err := a.MergeSiblings(pathA, []SiblingEntry{stale}); err != nil {
		t.Fatalf("MergeSiblings(stale): %v", err)
	}
	reopened, ok, err := LoadAndUnlock(pathA, "pf", "real-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock (A): %v", err)
	}
	d, _ = reopened.Devices()
	if len(d.Siblings) != 1 || d.Siblings[0].Label != "laptop" {
		t.Fatalf("stale entry replaced a newer one: %+v", d.Siblings)
	}

	if _, ok, _ := duressA.SiblingSyncEntries(); ok {
		t.Fatal("duress must not produce sibling entries")
	}
}

func TestMergeSiblingsRejectsForgedHeartbeat(t *testing.T) {
	pathA, a := newDevicesTestFile(t)
	_, b := newDevicesTestFile(t)
	entriesB, _, err := b.SiblingSyncEntries()
	if err != nil {
		t.Fatal(err)
	}
	entryB := entriesB[0]

	unsigned := entryB
	unsigned.LastSeenSig = keymodel.HybridSig{}
	if _, _, err := a.MergeSiblings(pathA, []SiblingEntry{unsigned}); err != nil {
		t.Fatal(err)
	}
	if d, _ := a.Devices(); len(d.Siblings) != 0 {
		t.Fatal("an unsigned entry was accepted")
	}

	if _, err := a.EndorseSibling(pathA, "net-secret", []SiblingEntry{entryB}); err != nil {
		t.Fatal(err)
	}
	forged := entryB
	forged.LastSeen = entryB.LastSeen.Add(time.Hour)
	forged.Label = "forged"
	if _, _, err := a.MergeSiblings(pathA, []SiblingEntry{forged}); err != nil {
		t.Fatal(err)
	}
	d, _ := a.Devices()
	if len(d.Siblings) != 1 || d.Siblings[0].Label == "forged" || !d.Siblings[0].LastSeen.Equal(entryB.LastSeen) {
		t.Fatalf("a forged sign of life was accepted: %+v", d.Siblings)
	}

	_, mallory := newDevicesTestFile(t)
	entriesM, _, err := mallory.SiblingSyncEntries()
	if err != nil {
		t.Fatal(err)
	}
	swapped := entriesM[0]
	swapped.DeviceID = entryB.DeviceID
	swapped.LastSeen = entryB.LastSeen.Add(2 * time.Hour)
	if _, _, err := a.MergeSiblings(pathA, []SiblingEntry{swapped}); err != nil {
		t.Fatal(err)
	}
	d, _ = a.Devices()
	if d.Siblings[0].Device.ID() != entryB.Device.ID() {
		t.Fatal("a known sibling's device key was replaced")
	}
}

func TestMarkSeenOutOfOrder(t *testing.T) {
	var d DeviceSection
	d.markSeen(shared.HexKey("e"), 2)
	if !wasSeen(d.LastBlob, d.SeenAbove, shared.HexKey("e"), 2) || wasSeen(d.LastBlob, d.SeenAbove, shared.HexKey("e"), 1) {
		t.Fatal("counter 1 must stay unseen after receiving 2 first")
	}
	d.markSeen(shared.HexKey("e"), 1)
	if d.LastBlob[shared.HexKey("e")] != 2 || len(d.SeenAbove) != 0 {
		t.Fatalf("watermark %d, above %v; want 2 and none", d.LastBlob[shared.HexKey("e")], d.SeenAbove)
	}
	if wasSeen(d.LastBlob, d.SeenAbove, shared.HexKey("e"), 3) {
		t.Fatal("counter 3 never received")
	}
}
