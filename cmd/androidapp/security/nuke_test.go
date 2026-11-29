package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"neutrino/internal/keystore"
)

func TestNukeToDecoyDestroysRealAndPromotesDecoy(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := AddContact(st, keystore.Contact{Username: "bob", IdentityPub: bobPub}); err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	old := st.Session

	promoted, err := NukeToDecoy(st)
	if err != nil {
		t.Fatalf("NukeToDecoy: %v", err)
	}
	if !promoted.Identity.IsDuress {
		t.Error("the promoted session must be the decoy")
	}
	if _, ok := openTestSlot(t, st, pwd); ok {
		t.Error("the real identity's password must no longer open any slot")
	}
	decoy, ok := openTestSlot(t, st, testDuressPassword)
	if !ok || !decoy.IsDuress {
		t.Fatal("the decoy slot must still open")
	}
	if err := old.SaveSlot(st.KsPath); err == nil {
		t.Error("a save through the destroyed session must be refused")
	}
	st.SetSession(promoted)
	if err := st.SaveKS(); err != nil {
		t.Errorf("a save through the promoted session must work: %v", err)
	}
}
