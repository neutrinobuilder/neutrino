package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"neutrino/androidapp/appstate"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

func liveContacts(ks *keystore.Keystore) []keystore.Contact {
	var out []keystore.Contact
	for _, c := range ks.ContactsSnapshot() {
		if len(c.IdentityPub) == ed25519.PublicKeySize {
			out = append(out, c)
		}
	}
	return out
}

func TestAddContactMirrorsIntoDecoy(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := AddContact(st, keystore.Contact{Username: "bob", IdentityPub: bobPub}); err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	real := reloadTestIdentity(t, st, pwd)
	if _, ok := real.GetContactByPub(bobPub); !ok {
		t.Fatal("the contact must be persisted in the real slot")
	}
	decoy, ok := openTestSlot(t, st, testDuressPassword)
	if !ok || !decoy.IsDuress {
		t.Fatal("the decoy slot must open")
	}
	got := liveContacts(decoy)
	if len(got) != 1 {
		t.Fatalf("decoy contacts = %d, want 1", len(got))
	}
	if _, ok := decoy.GetContactByPub(bobPub); ok {
		t.Error("the decoy contact must not be the real one")
	}
}

func TestDeleteContactEmptiesBothSides(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := AddContact(st, keystore.Contact{Username: "bob", IdentityPub: bobPub}); err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	if err := DeleteContact(st, bobPub); err != nil {
		t.Fatalf("DeleteContact: %v", err)
	}
	real := reloadTestIdentity(t, st, pwd)
	if len(liveContacts(real)) != 0 {
		t.Error("the real slot must have no live contact left")
	}
	if !real.HasDeletedContact(bobPub) {
		t.Error("the deletion must leave a tombstone")
	}
	decoy, _ := openTestSlot(t, st, testDuressPassword)
	if len(liveContacts(decoy)) != 0 {
		t.Error("the decoy counterpart must be emptied too")
	}
}

func TestAddContactsSkipsDeletedContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bob := keystore.Contact{Username: "bob", IdentityPub: bobPub}
	if err := AddContact(st, bob); err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	if err := DeleteContact(st, bobPub); err != nil {
		t.Fatalf("DeleteContact: %v", err)
	}
	added, _, rejected, err := AddContacts(st, []keystore.Contact{bob})
	if err != nil {
		t.Fatalf("AddContacts: %v", err)
	}
	if added != 0 || len(rejected) != 1 {
		t.Errorf("added=%d rejected=%d, want 0 and 1", added, len(rejected))
	}
}

func TestDeleteUnknownContactIsNoop(t *testing.T) {
	st, _ := newTestState(t, "alice")
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := DeleteContact(st, unknown); err != nil {
		t.Fatalf("DeleteContact: %v", err)
	}
}

// TestContactTombstoneKnockDeletesContact: a "contact_tombstone" knock
// from a sibling that deleted a contact deletes it here too.
func TestContactTombstoneKnockDeletesContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	sibling, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bob := keystore.Contact{Username: "bob", IdentityPub: bobPub}
	for _, s := range []*appstate.State{st, sibling} {
		if err := AddContact(s, bob); err != nil {
			t.Fatalf("AddContact: %v", err)
		}
	}
	if err := DeleteContact(sibling, bobPub); err != nil {
		t.Fatalf("DeleteContact: %v", err)
	}
	row, ok := sibling.KS.DeletedContactRow(bobPub)
	if !ok {
		t.Fatal("no tombstone row on the sibling")
	}
	rows, err := json.Marshal([]keystore.DeletedContact{row})
	if err != nil {
		t.Fatal(err)
	}
	applyContactTombstone(st, shared.KnockPayload{Type: "contact_tombstone", ContactTombstone: &shared.ContactTombstonePayload{Rows: rows}})
	if len(st.LiveContacts()) != 0 {
		t.Fatal("the contact deleted on the sibling must be deleted here too")
	}
	if !st.KS.HasDeletedContact(bobPub) {
		t.Error("the adopted deletion must leave a tombstone")
	}
}
