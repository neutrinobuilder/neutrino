package screens

import (
	"bytes"
	"strings"
	"testing"

	"neutrino/internal/keystore"
)

func TestIdentityQRContentRoundTripsWithParsePeerURI(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	content := identityQRContent(ks)
	if !strings.HasPrefix(content, "nu://alice/") {
		t.Fatalf("content %q", content[:20])
	}
	username, gotPub, gotMLKEM, gotMLDSA, card, err := parsePeerURI(content)
	if err != nil {
		t.Fatalf("parsePeerURI(identityQRContent(...)): %v", err)
	}
	if username != "alice" || !bytes.Equal(gotPub, ks.IdentityPubKey()) || card != ks.CardOf(nil) {
		t.Error("the identityQRContent → parsePeerURI round trip does not keep username/pub/card")
	}
	if !bytes.Equal(gotMLKEM, ks.MLKEMPubBytes()) || !bytes.Equal(gotMLDSA, ks.MLDSAPubBytes()) {
		t.Error("the round trip does not keep the legacy keys")
	}
}
