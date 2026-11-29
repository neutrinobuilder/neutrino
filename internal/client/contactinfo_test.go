package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

func TestIdentityURIRoundTrip(t *testing.T) {
	root, err := keymodel.RootFromSeed(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	card, err := keymodel.Card{Root: root.Public(), Chain: []keymodel.DeviceCert{keymodel.IssueCert(root, dev.Public(), time.Now().Unix())}, Shown: dev.ID()}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	uri := IdentityURI("bob", card)
	if uri != "nu://bob/"+card {
		t.Fatalf("uri %q", uri)
	}
	name, c, enc, err := ParseIdentityURI(uri)
	if err != nil || name != "bob" || enc != card {
		t.Fatalf("parse: %q %v", name, err)
	}
	if !bytes.Equal(CardIdentity(c), root.Public().Sign.Ed) {
		t.Fatal("identity key")
	}
	if _, _, _, err := ParseIdentityURI("nu://bob/AQ==/Ag=="); err == nil {
		t.Fatal("URI of the previous format accepted")
	}
}

func TestContactInfoLines(t *testing.T) {
	my, _, _ := ed25519.GenerateKey(nil)
	peer, _, _ := ed25519.GenerateKey(nil)
	intro := bytes.Repeat([]byte{0xab}, 32)
	yes := true
	seenAt := time.Now()
	lines := ContactInfoLines(InfoContact{
		DisplayName: "Bobby", Username: "bob", URI: "nu://bob/x", Addr: "a.onion",
		LocalName: "Bobby", IdentityPub: peer, IntroducedBy: "carol", IntroducedByPub: intro,
		IntroducerName: "Carolina", TrustTag: "TAG", SeenByPeer: &yes, SeenByPeerAt: seenAt,
	}, my)
	text := strings.Join(lines, "\n")
	for _, want := range []string{
		fmt.Sprintf(i18n.T("tui.contact_info_header"), "Bobby", "bob"),
		"  uri:   nu://bob/x",
		"  addr:  a.onion",
		fmt.Sprintf(i18n.T("tui.info_local_name"), "Bobby"),
		fmt.Sprintf(i18n.T("tui.info_introduced_by"), "Carolina ·"+hex.EncodeToString(intro[:4])),
		fmt.Sprintf(i18n.T("tui.info_safety_code"), shared.SafetyCode(my, peer)),
		fmt.Sprintf(i18n.T("tui.info_trust_status"), "TAG"),
		i18n.T("tui.info_last_seen_never"),
		fmt.Sprintf(i18n.T("tui.info_seen_by_peer_today"), FormatLocalTimestamp(seenAt)),
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
}

func TestTrustTagDangerPrevails(t *testing.T) {
	if TrustTag(true, true, "carol") != i18n.T("tui.contact_danger_tag") {
		t.Fatal("danger does not prevail")
	}
	if TrustTag(false, false, "") != i18n.T("tui.contact_unverified_tag") {
		t.Fatal("unknown contact: wrong tag")
	}
}
