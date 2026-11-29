package security

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

func TestSafetyCodeForUnknownContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	unknownPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := SafetyCodeFor(st, unknownPub); err == nil {
		t.Fatal("want an error for an unknown contact")
	}
}

func TestSafetyCodeForKnownContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})

	code, err := SafetyCodeFor(st, bobPub)
	if err != nil {
		t.Fatalf("SafetyCodeFor: %v", err)
	}
	want := shared.SafetyCode(st.KS.IdentityPubKey(), bobPub)
	if code != want {
		t.Errorf("code = %q, want %q", code, want)
	}
}

func TestMarkVerifiedUnknownContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	unknownPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := MarkVerified(context.Background(), st, unknownPub); err == nil {
		t.Fatal("want an error for an unknown contact")
	}
}

func TestMarkVerified(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})

	if err := MarkVerified(context.Background(), st, bobPub); err != nil {
		t.Fatalf("MarkVerified: %v", err)
	}
	c, ok := st.KS.GetContactByPub(bobPub)
	if !ok || !c.Verified {
		t.Fatal("the contact should be Verified")
	}

	reloaded := reloadTestIdentity(t, st, pwd)
	c2, ok := reloaded.GetContactByPub(bobPub)
	if !ok || !c2.Verified {
		t.Error("Verified should have been stored on disk")
	}
}

func TestMarkUnverified(t *testing.T) {
	st, pwd := newTestState(t, "alice")
	unknownPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := MarkUnverified(st, unknownPub); err == nil {
		t.Fatal("expected an error for an unknown contact")
	}

	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub, Verified: true})
	if err := MarkUnverified(st, bobPub); err != nil {
		t.Fatalf("MarkUnverified: %v", err)
	}
	if c, ok := st.KS.GetContactByPub(bobPub); !ok || c.Verified {
		t.Fatal("the contact must no longer be Verified")
	}
	reloaded := reloadTestIdentity(t, st, pwd)
	if c, ok := reloaded.GetContactByPub(bobPub); !ok || c.Verified {
		t.Error("the removed verification must be persisted on disk")
	}
}
