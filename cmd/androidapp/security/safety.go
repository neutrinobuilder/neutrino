package security

import (
	"context"
	"fmt"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// SafetyCodeFor computes the Safety Number for a contact, resolved by
// IdentityPub (two contacts can share the same Username), equivalent of
// cmdSafety (tui.go).
func SafetyCodeFor(st *appstate.State, pub []byte) (string, error) {
	contact, ok := st.KS.GetContactByPub(pub)
	if !ok || len(contact.IdentityPub) != 32 {
		return "", fmt.Errorf("%s", i18n.T("android.err_contact_not_found"))
	}
	return shared.SafetyCode(st.KS.IdentityPubKey(), contact.IdentityPub), nil
}

// MarkVerified marks a contact as verified after an out-of-band Safety
// Number comparison, equivalent of applyVerification (tui.go). Resolved by
// IdentityPub, same reason as SafetyCodeFor above.
func MarkVerified(ctx context.Context, st *appstate.State, pub []byte) error {
	if !st.KS.UpdateContactByPub(pub, func(c *keystore.Contact) { c.Verified = true }) {
		return fmt.Errorf("%s", i18n.T("android.err_contact_not_found"))
	}
	return st.SaveKS()
}

// MarkUnverified removes the Verified mark from a contact, resolved by
// identity key: the inverse of MarkVerified (desktop: /sec-unverify).
func MarkUnverified(st *appstate.State, pub []byte) error {
	if !st.KS.UpdateContactByPub(pub, func(c *keystore.Contact) { c.Verified = false }) {
		return fmt.Errorf("%s", i18n.T("android.err_contact_not_found"))
	}
	return st.SaveKS()
}
