package screens

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"neutrino/internal/client"
	"neutrino/internal/keystore"
)

func TestParsePeerURIFullFormat(t *testing.T) {
	ks, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	username, gotPub, _, _, card, err := parsePeerURI("  " + client.IdentityURI("bob", ks.CardOf(nil)) + "\n")
	if err != nil {
		t.Fatalf("parsePeerURI: %v", err)
	}
	if username != "bob" || string(gotPub) != string(ks.IdentityPubKey()) || card == "" {
		t.Errorf("parsed %q %x card=%v", username, gotPub, card != "")
	}
}

func TestParsePeerURIRejectsInvalidInput(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, raw := range []string{
		"only-username",
		"dave not-valid-base64!!",
		"dave " + base64.StdEncoding.EncodeToString(pub),
		"nu://soloUsername",
		"nu://bob/" + base64.StdEncoding.EncodeToString(pub),
		"nu://bob/" + base64.StdEncoding.EncodeToString(pub) + "/AAAA",
	} {
		if _, _, _, _, _, err := parsePeerURI(raw); err == nil {
			t.Errorf("parsePeerURI(%q): want an error", raw)
		}
	}
}
