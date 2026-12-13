//go:build !race

package screens

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2/theme"

	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// addTestContact stores username as a direct contact, from its card.
func addTestContact(t *testing.T, h *uiHarness, username string) []byte {
	t.Helper()
	other, err := keystore.New(username)
	if err != nil {
		t.Fatal(err)
	}
	card, err := other.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard(username, "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := security.AddContact(h.st, c); err != nil {
		t.Fatal(err)
	}
	return c.IdentityPub
}

func TestContactDetailRenameVerifyDelete(t *testing.T) {
	h := newSessionHarness(t)
	pub := addTestContact(t, h, "bob")

	h.show(BuildContacts)
	h.tap("bob")

	h.set("bob", "Roberto")
	h.tap(i18n.T("android.rename"))
	if c, _ := h.st.KS.GetContactByPub(pub); c.LocalName != "Roberto" {
		t.Fatalf("rename: LocalName = %q, want Roberto", c.LocalName)
	}
	if s, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); err != nil || !ok {
		t.Fatal(err)
	} else if c, _ := s.Identity.GetContactByPub(pub); c.LocalName != "Roberto" {
		t.Fatal("rename: not stored on disk")
	}

	h.tap(i18n.T("android.safety_number_title"))
	h.tap(i18n.T("android.mark_verified"))
	if c, _ := h.st.KS.GetContactByPub(pub); !c.Verified {
		t.Fatalf("mark verified: contact not verified; labels %q", h.texts())
	}
	h.tap(i18n.T("android.unmark_verified"))
	if c, _ := h.st.KS.GetContactByPub(pub); c.Verified {
		t.Fatal("unmark verified: contact still verified")
	}

	h.tap(i18n.T("android.delete"))
	if _, ok := h.st.KS.GetContactByPub(pub); ok {
		t.Fatal("delete: contact still in the address book")
	}
	if !consoleHas(h, "Roberto") {
		t.Errorf("delete: no Console line; console %q", h.st.ConsoleLines())
	}
	if h.hasText("Roberto") {
		t.Error("delete: the deleted contact is still listed")
	}
}

func TestLanguageSettingStoresChoice(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildLangSettings)
	h.tap("Deutsch")
	if got := h.app.Preferences().String("lang"); got != "de" {
		t.Fatalf("stored language preference = %q, want de", got)
	}
	if !h.hasText("Deutsch") {
		t.Errorf("the current language label does not show the choice; labels %q", h.texts())
	}
}

// TestContactsListFollowsAddressBook: a contact deleted while the page is
// open (as an identity update from a sibling does) leaves the list at the
// next contacts tick, and the selection of another contact survives.
func TestContactsListFollowsAddressBook(t *testing.T) {
	h := newSessionHarness(t)
	bobPub := addTestContact(t, h, "bob")
	addTestContact(t, h, "carol")
	h.show(BuildContacts)

	var checks []*tappableIcon
	for _, o := range h.objects() {
		if ic, ok := o.(*tappableIcon); ok && ic.icon.Resource == theme.CheckButtonIcon() {
			checks = append(checks, ic)
		}
	}
	if len(checks) != 2 {
		t.Fatalf("found %d contact checkboxes, want 2", len(checks))
	}
	h.tapObj(checks[1])
	selectedOne := fmt.Sprintf(i18n.T("android.invite_selected_n"), 1)
	if !h.hasButton(selectedOne) {
		t.Fatalf("carol not selected; labels %q", h.texts())
	}

	if err := security.DeleteContact(h.st, bobPub); err != nil {
		t.Fatal(err)
	}
	h.st.FireContactsTick()
	settle()

	if h.hasText("bob") {
		t.Error("contact deleted in the address book still listed")
	}
	if !h.hasText("carol") {
		t.Error("remaining contact no longer listed")
	}
	if !h.hasButton(selectedOne) {
		t.Errorf("selection of carol lost after the rebuild; labels %q", h.texts())
	}
}

// TestContactDetailFingerprints: the safety number section shows the
// fingerprint of the contact's device and of this device, for the
// out-of-band comparison the safety number alone cannot make.
func TestContactDetailFingerprints(t *testing.T) {
	h := newSessionHarness(t)
	other, err := keystore.New("carol")
	if err != nil {
		t.Fatal(err)
	}
	card, err := other.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard("carol", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := security.AddContact(h.st, c); err != nil {
		t.Fatal(err)
	}
	h.show(BuildContacts)
	h.tap("carol")
	h.tap(i18n.T("android.safety_number_title"))
	text := strings.Join(h.texts(), "\n")
	for _, fp := range []string{other.OwnFingerprint(), h.st.KS.OwnFingerprint()} {
		if fp == "" || !strings.Contains(text, fp) {
			t.Fatalf("fingerprint %q missing; labels %q", fp, h.texts())
		}
	}
}
