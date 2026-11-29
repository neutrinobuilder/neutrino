package keystore

import (
	"path/filepath"
	"testing"
	"time"
)

// plainSession opens the decoy identity of a fresh file: AddPlainContacts
// applies the same tombstone rule as AddMirroredContacts.
func plainSession(t *testing.T) *UnlockedSlot {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keystore.json")
	real := &Keystore{Version: version, Username: "alice", Contacts: []Contact{}}
	duress := &Keystore{Version: version, Username: "alice-decoy", Contacts: []Contact{}}
	if _, err := CreateFile(path, "pf", "real-secret", "duress-secret", "net-secret", real, duress, nil); err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	u, ok, err := LoadAndUnlock(path, "pf", "duress-secret")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	return u
}

// TestManualReaddLiftsTombstone: after a deletion a sync copy is still
// rejected, a manual add is admitted and lifts the tombstone; a new
// deletion makes it apply again.
func TestManualReaddLiftsTombstone(t *testing.T) {
	u := plainSession(t)
	pub := []byte("carol-pub-0123456789abcdef012345")
	u.Identity.RecordContactDeletion(pub)

	_, _, rejected, err := u.AddPlainContacts([]Contact{{Username: "carol", IdentityPub: pub}})
	if err != nil || len(rejected) != 1 {
		t.Fatalf("sync copy of a deleted contact: rejected=%d err=%v, want 1 rejection", len(rejected), err)
	}

	c := Contact{Username: "carol", IdentityPub: pub}
	u.Identity.MarkManualReadd(&c)
	if c.ReaddedAt.IsZero() {
		t.Fatal("MarkManualReadd did not set ReaddedAt on a deleted contact")
	}
	added, _, rejected, err := u.AddPlainContacts([]Contact{c})
	if err != nil || added != 1 || len(rejected) != 0 {
		t.Fatalf("manual re-add: added=%d rejected=%d err=%v", added, len(rejected), err)
	}
	if u.Identity.HasDeletedContact(pub) {
		t.Fatal("tombstone still applies after a manual re-add")
	}

	u.Identity.RecordContactDeletion(pub)
	if !u.Identity.HasDeletedContact(pub) {
		t.Fatal("a deletion after the re-add does not apply")
	}
}

// TestMarkManualReaddWithoutTombstone leaves ReaddedAt zero.
func TestMarkManualReaddWithoutTombstone(t *testing.T) {
	u := plainSession(t)
	c := Contact{Username: "dave", IdentityPub: []byte("dave-pub-0123456789abcdef0123456")}
	u.Identity.MarkManualReadd(&c)
	if !c.ReaddedAt.IsZero() {
		t.Fatal("ReaddedAt set for a contact never deleted")
	}
}

// TestReaddPropagatesToSibling: a sibling still holding the tombstone
// admits a copy re-added after that deletion, not one re-added before.
func TestReaddPropagatesToSibling(t *testing.T) {
	u := plainSession(t)
	pub := []byte("erin-pub-0123456789abcdef0123456")
	u.Identity.RecordContactDeletion(pub)
	deletedAt := u.Identity.DeletedContacts[0].DeletedAt

	old := Contact{Username: "erin", IdentityPub: pub, ReaddedAt: deletedAt.Add(-time.Hour)}
	if _, _, rejected, _ := u.AddPlainContacts([]Contact{old}); len(rejected) != 1 {
		t.Fatal("a copy re-added before the deletion was admitted")
	}
	newer := Contact{Username: "erin", IdentityPub: pub, ReaddedAt: deletedAt.Add(time.Hour)}
	added, _, rejected, err := u.AddPlainContacts([]Contact{newer})
	if err != nil || added != 1 || len(rejected) != 0 {
		t.Fatalf("copy re-added after the deletion: added=%d rejected=%d err=%v", added, len(rejected), err)
	}
}

// TestAdoptDeletedContactKeepsLatest: an incoming deletion older than
// the local re-add does not apply, a newer one does.
func TestAdoptDeletedContactKeepsLatest(t *testing.T) {
	ks := &Keystore{}
	pub := []byte("frank")
	t0 := time.Now()
	ks.DeletedContacts = []DeletedContact{{IdentityPub: pub, DeletedAt: t0, ReaddedAt: t0.Add(time.Minute)}}

	if ks.AdoptDeletedContact(DeletedContact{IdentityPub: pub, DeletedAt: t0}) {
		t.Fatal("an older deletion applies over a later re-add")
	}
	if !ks.AdoptDeletedContact(DeletedContact{IdentityPub: pub, DeletedAt: t0.Add(2 * time.Minute), ConfirmedSiblings: [][]byte{[]byte("b")}}) {
		t.Fatal("a newer deletion does not apply")
	}
	if got := ks.DeletedContacts[0].ConfirmedSiblings; len(got) != 1 {
		t.Fatalf("confirmations of the newer deletion = %d, want 1", len(got))
	}
	if !(&Keystore{}).AdoptDeletedContact(DeletedContact{IdentityPub: pub, DeletedAt: t0}) {
		t.Fatal("a brand new row does not apply")
	}
}
