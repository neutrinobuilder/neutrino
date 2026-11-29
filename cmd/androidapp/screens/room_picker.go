package screens

import (
	"crypto/ed25519"
	"fmt"
	"neutrino/internal/client"
	"strings"

	"neutrino/internal/i18n"
)

// parsePeerURI parses nu://username/card (client.ParseIdentityURI), the
// same format as the identity QR code (share.go:identityQRContent) and
// cmdAddContact on desktop (tui.go:parseNuURI): the identity key the card
// names, its legacy ML-KEM-768 and ML-DSA-65 keys, and the encoded card.
//
// Only an identity card names a contact's root and devices: anything
// else is refused.
func parsePeerURI(raw string) (username string, pub ed25519.PublicKey, mlkemPub, mldsaPub []byte, card string, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "nu://") {
		return "", nil, nil, nil, "", fmt.Errorf("%s", i18n.T("tui.err_usage_add_contact_manual"))
	}
	username, c, card, err := client.ParseIdentityURI(raw)
	if err != nil {
		return "", nil, nil, nil, "", fmt.Errorf("%s", i18n.T("android.err_invalid_peer_uri"))
	}
	return username, ed25519.PublicKey(client.CardIdentity(c)), c.Legacy.MLKEM, c.Legacy.MLDSA, card, nil
}
