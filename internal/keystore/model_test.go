package keystore

import (
	"bytes"
	"encoding/json"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
	"path/filepath"
	"testing"
	"time"

	"neutrino/internal/keymodel"
)

func TestNewIdentityHasModelKeys(t *testing.T) {
	ks, err := New("alice")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ks.ModelDevice()
	if err != nil {
		t.Fatal(err)
	}
	root, err := ks.OpenRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	g := ks.ModelOwnGraph()
	if g == nil || g.Root().ID() != root.ID() {
		t.Fatal("own graph missing or of another root")
	}
	if st, ok := g.State(dev.ID(), time.Now().Unix()); !ok || st != keymodel.Valid {
		t.Fatalf("own device in own graph: %v %v", st, ok)
	}
	changed, err := ks.EnsureModel(time.Now())
	if err != nil || changed {
		t.Fatalf("EnsureModel on a complete keystore changed it: %v %v", changed, err)
	}
	other, _ := New("alice")
	od, _ := other.ModelDevice()
	if od.ID() == dev.ID() {
		t.Fatal("two identities share a device key")
	}
}

// The 24 words alone rebuild the same root; the device key is new.
func TestMnemonicRebuildsModelRoot(t *testing.T) {
	ks, _ := New("alice")
	words, err := ks.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := ks.OpenRoot("test")
	restored, err := ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	r2, _ := restored.OpenRoot("test")
	if r1.ID() != r2.ID() {
		t.Fatal("root not rebuilt from the words")
	}
	d1, _ := ks.ModelDevice()
	d2, _ := restored.ModelDevice()
	if d1.ID() == d2.ID() {
		t.Fatal("device key rebuilt from the words")
	}
	if restored.ModelOwnGraph().Root().ID() != r2.ID() {
		t.Fatal("restored graph of another root")
	}
}

// The backup never carries the device key; the restored device enters the
// origin's graph certified by the root alone, so it is to confirm.
func TestBackupExcludesModelDeviceKey(t *testing.T) {
	ks, _ := New("alice")
	words, _ := ks.Mnemonic()
	plain, err := ks.backupPlain(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["model_device_key"]; ok {
		t.Fatal("device key in the backup")
	}
	if _, ok := fields["model_graph"]; !ok {
		t.Fatal("graph missing from the backup")
	}
	data, err := ks.exportBackupFile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := ks.ModelDevice()
	dev, err := restored.ModelDevice()
	if err != nil {
		t.Fatal(err)
	}
	if dev.ID() == orig.ID() {
		t.Fatal("restored device reuses the origin's key")
	}
	g := restored.ModelOwnGraph()
	now := time.Now().Unix()
	if st, _ := g.State(orig.ID(), now); st != keymodel.Valid {
		t.Fatalf("origin in the restored graph: %v", st)
	}
	if st, _ := g.State(dev.ID(), now); st != keymodel.ToConfirm {
		t.Fatalf("restored device before its siblings endorse it: %v", st)
	}
}

func TestModelSurvivesSaveAndUnlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ks")
	real, _ := New("alice")
	duress, _ := New("decoy")
	duress.IsDuress = true
	if _, err := CreateFile(path, "pf", "pi", "pd", "pn", real, duress, nil); err != nil {
		t.Fatal(err)
	}
	s, ok, err := LoadAndUnlock(path, "pf", "pi")
	if err != nil || !ok {
		t.Fatalf("unlock: %v %v", ok, err)
	}
	d1, _ := real.ModelDevice()
	d2, err := s.Identity.ModelDevice()
	if err != nil || d1.ID() != d2.ID() {
		t.Fatal("device key changed across save and unlock")
	}
	if s.Identity.ModelOwnGraph() == nil {
		t.Fatal("graph lost")
	}
	sd, ok, err := LoadAndUnlock(path, "pf", "pd")
	if err != nil || !ok {
		t.Fatalf("duress unlock: %v %v", ok, err)
	}
	if _, err := sd.Identity.ModelDevice(); err != nil {
		t.Fatal("duress identity without a device key: it would look different from a real one")
	}
}

func mustCard(t *testing.T, ks *Keystore) keymodel.Card {
	t.Helper()
	c, err := ks.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := keymodel.DecodeCard(s)
	if err != nil {
		t.Fatal(err)
	}
	return c2
}

func befriend(t *testing.T, a, b *Keystore) {
	t.Helper()
	cb, err := ContactFromCard("b", "", mustCard(t, b), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.AddContact(cb)
	ca, err := ContactFromCard("a", "", mustCard(t, a), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.AddContact(ca)
}

func TestKnockBetweenContacts(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	carol, _ := New("carol")
	for _, ks := range []*Keystore{alice, bob, carol} {
		ks.SetNetKind(transport.KindI2P)
	}
	befriend(t, alice, bob)
	if alice.ContactAddress(bob.IdentityPubKey()) != bob.OwnAddress() {
		t.Fatal("contact address is not the device's")
	}
	body, err := alice.SealKnockTo(bob.IdentityPubKey(), bob.OwnAddress(), shared.KnockPayload{Type: "probe_ping", FromUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	kp, changed, err := bob.OpenKnock([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !changed || kp.Type != "probe_ping" || !bytes.Equal(kp.FromIdentityPub, alice.IdentityPubKey()) || !bytes.Equal(kp.DevicePub, alice.DevicePub) {
		t.Fatalf("opened %+v changed=%v", kp, changed)
	}
	// Bob now knows alice's device from her knock: his reply uses the tag
	// between the two devices, and alice accepts it.
	reply, err := bob.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "probe_ack"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.OpenKnock([]byte(reply)); err != nil {
		t.Fatal(err)
	}
	// A stranger's knock and a knock to the wrong address are refused.
	befriend(t, carol, alice)
	fromCarol, _ := carol.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "x"})
	if _, _, err := bob.OpenKnock([]byte(fromCarol)); err == nil {
		t.Fatal("knock sealed for alice opened by bob")
	}
	if _, err := alice.SealKnockTo(bob.IdentityPubKey(), "nowhere.b32.i2p", shared.KnockPayload{}); err != ErrNoModelDevice {
		t.Fatalf("unknown address: %v", err)
	}
}

func TestSiblingEntersOwnGraph(t *testing.T) {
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
	// The restored device knows the origin's address from the backup.
	if a2.SiblingAddress(a1.DeviceID) != a1.OwnAddress() {
		t.Fatal("origin's address unknown to the restored device")
	}
	// The restored device's first knock, its introduction, is opened but
	// endorses nothing: its device stays to confirm until the network
	// holds it valid. The records exchanged over the siblings' channel
	// then bring the endorsements in both directions.
	body, _ := a2.SealKnockTo(a2.IdentityPubKey(), a1.OwnAddress(), shared.KnockPayload{Type: "device_sync"})
	if _, _, err := a1.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
	d2, _ := a2.ModelDevice()
	if st, _ := a1.ModelOwnGraph().State(d2.ID(), time.Now().Unix()); st != keymodel.ToConfirm {
		t.Fatalf("a2 on a1 after its knock alone: %v", st)
	}
	body, _ = a2.SealKnockTo(a2.IdentityPubKey(), a1.OwnAddress(), shared.KnockPayload{Type: "probe_ping"})
	if _, _, err := a1.OpenKnock([]byte(body)); err != ErrKnockDevice {
		t.Fatalf("a knock other than device_sync from a device to confirm: %v", err)
	}
	a1.AppendKnownDevice(a2.OwnDeviceRecord())
	a1.EndorseDeviceRecord(a2.OwnDeviceRecord())
	a2.AppendKnownDevice(a1.OwnDeviceRecord())
	a2.EndorseDeviceRecord(a1.OwnDeviceRecord())
	if a1.SiblingAddress(a2.DeviceID) != a2.OwnAddress() {
		t.Fatal("sibling address")
	}
	if st, _ := a2.ModelOwnGraph().State(d2.ID(), time.Now().Unix()); st != keymodel.Valid {
		t.Fatalf("a2 in its own graph after a1's endorsement: %v", st)
	}
	// A contact of alice who knew only a1 accepts a2 from the chain it
	// sends.
	bob, _ := New("bob")
	bob.SetNetKind(transport.KindTor)
	befriend(t, a1, bob)
	cb, _ := ContactFromCard("b", "", mustCard(t, bob), time.Now())
	a2.AddContact(cb)
	body, err = a2.SealKnockTo(bob.IdentityPubKey(), bob.OwnAddress(), shared.KnockPayload{Type: "probe_ping"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
}

// A device restored from the 24 words alone starts its own graph with
// itself first; a contact learns it, endorsed, from the probes of the
// device that admitted it.
func TestDeviceFromWordsReachesContacts(t *testing.T) {
	b1, _ := New("bob")
	words, _ := b1.Mnemonic()
	b2, err := ImportFromMnemonic(words, "bob")
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := New("alice")
	for _, ks := range []*Keystore{alice, b1, b2} {
		ks.SetNetKind(transport.KindTor)
	}
	// b2 knocks b1, and the two admit each other.
	b2.AppendKnownDevice(b1.OwnDeviceRecord())
	b2.EndorseDeviceRecord(b1.OwnDeviceRecord())
	body, _ := b2.SealKnockTo(b2.IdentityPubKey(), b1.OwnAddress(), shared.KnockPayload{Type: "device_sync"})
	if _, _, err := b1.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
	b1.EndorseDeviceRecord(b2.OwnDeviceRecord())
	befriend(t, alice, b1)
	ca, _ := ContactFromCard("alice", "", mustCard(t, alice), time.Now())
	b2.AddContact(ca)
	// b1's probe carries b2 endorsed; then b2's own knock is accepted.
	probe, _ := b1.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "probe_ping"})
	if _, _, err := alice.OpenKnock([]byte(probe)); err != nil {
		t.Fatal(err)
	}
	body, err = b2.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "invite"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.OpenKnock([]byte(body)); err != nil {
		t.Fatalf("knock from the device restored from the words: %v", err)
	}
}

// TestAuthorizeDevice covers the entry of a device in a room hosted here:
// this identity's own device and a contact's valid device enter, with the
// identity they belong to; a stranger's device does not; a device the
// contact revoked does not.
func TestAuthorizeDevice(t *testing.T) {
	alice, _ := New("alice")
	bob, _ := New("bob")
	eve, _ := New("eve")
	befriend(t, alice, bob)
	own, _ := alice.ModelDevicePub()
	if pub, member, _, ok := alice.AuthorizeDevice(own, nil); !ok || string(pub) != string(alice.IdentityPubKey()) || member == "" {
		t.Fatal("own device refused")
	}
	bobDev, _ := bob.ModelDevicePub()
	if pub, member, _, ok := alice.AuthorizeDevice(bobDev, nil); !ok || string(pub) != string(bob.IdentityPubKey()) {
		t.Fatal("contact's device refused")
	} else if mb, err := keymodel.DecodeMember(member); err != nil || mb.Cert.Device.ID() != bobDev.ID() {
		t.Fatalf("member not shown with its device: %v", err)
	}
	if !bob.ValidDeviceOf(alice.IdentityPubKey(), own) {
		t.Fatal("ValidDeviceOf: alice's device not valid for bob")
	}
	eveDev, _ := eve.ModelDevicePub()
	if _, _, _, ok := alice.AuthorizeDevice(eveDev, eve.OwnChain()); ok {
		t.Fatal("stranger's device accepted")
	}
	bobRoot, err := bob.OpenRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	bobMember := func() keymodel.Member {
		var cert keymodel.DeviceCert
		for _, c := range bob.OwnChain() {
			if c.Device.ID() == bobDev.ID() {
				cert = c
			}
		}
		return keymodel.Member{Root: bobRoot.Public(), Cert: cert, Legacy: keymodel.CardLegacy{Identity: bob.IdentityPubKey()}}
	}
	if !alice.VerifyMember(bob.IdentityPubKey(), bobMember()) {
		t.Fatal("VerifyMember: contact's device refused")
	}
	if alice.VerifyMember(eve.IdentityPubKey(), bobMember()) {
		t.Fatal("VerifyMember: a device shown under another identity accepted")
	}
	// bob's device revokes itself: from then on it is out everywhere.
	if err := bob.RevokeSelf(); err != nil {
		t.Fatal(err)
	}
	news, _ := bob.SealKnockTo(alice.IdentityPubKey(), alice.OwnAddress(), shared.KnockPayload{Type: "graph_news"})
	if _, changed, _ := alice.OpenKnock([]byte(news)); !changed {
		t.Fatal("the revocation changed nothing")
	}
	if _, _, _, ok := alice.AuthorizeDevice(bobDev, nil); ok {
		t.Fatal("revoked device accepted")
	}
	if alice.VerifyMember(bob.IdentityPubKey(), bobMember()) {
		t.Fatal("VerifyMember: revoked device trusted")
	}
	if alice.ValidDeviceOf(bob.IdentityPubKey(), bobDev) {
		t.Fatal("ValidDeviceOf: revoked device valid")
	}
}

// TestSelfProbeOfDeviceToConfirm: a device still to confirm in its own
// graph receives its own self_probe (its address is reachable), while its
// other knocks to itself and its self_probe to another device are still
// refused.
func TestSelfProbeOfDeviceToConfirm(t *testing.T) {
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
	d2, _ := a2.ModelDevice()
	if st, _ := a2.ModelOwnGraph().State(d2.ID(), time.Now().Unix()); st != keymodel.ToConfirm {
		t.Fatalf("restored device in its own graph: %v, want to confirm", st)
	}
	self := func(typ string) error {
		body, err := a2.SealKnockTo(a2.IdentityPubKey(), a2.OwnAddress(), shared.KnockPayload{Type: typ})
		if err != nil {
			t.Fatalf("seal %s: %v", typ, err)
		}
		_, _, err = a2.OpenKnock([]byte(body))
		return err
	}
	if err := self("self_probe"); err != nil {
		t.Fatalf("own self_probe refused: %v", err)
	}
	if err := self("probe_ping"); err != ErrKnockDevice {
		t.Fatalf("another knock to itself: %v, want refused", err)
	}
	body, _ := a2.SealKnockTo(a2.IdentityPubKey(), a1.OwnAddress(), shared.KnockPayload{Type: "self_probe"})
	if _, _, err := a1.OpenKnock([]byte(body)); err != ErrKnockDevice {
		t.Fatalf("self_probe of a device to confirm to another device: %v, want refused", err)
	}
}
