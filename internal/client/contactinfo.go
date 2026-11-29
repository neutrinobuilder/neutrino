// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package client

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// InfoSelf is the "self" entry of the /cnt-info picker, shared by desktop
// and Android.
const InfoSelf = "self"

// IdentityURI is the nu:// URI of an identity: its username and its card
// (keymodel.Card.Encode), the root and the certificates of the device
// showing it.
func IdentityURI(username, card string) string {
	return "nu://" + username + "/" + card
}

// ParseIdentityURI parses and checks a nu:// URI: the username, the card,
// and the identity key the card names (the legacy one when present).
func ParseIdentityURI(uri string) (username string, card keymodel.Card, encoded string, err error) {
	bad := errors.New(i18n.T("tui.err_qr_invalid_format"))
	if !strings.HasPrefix(uri, "nu://") {
		return "", keymodel.Card{}, "", bad
	}
	path := strings.TrimPrefix(uri, "nu://")
	i := strings.IndexByte(path, '/')
	if i <= 0 {
		return "", keymodel.Card{}, "", bad
	}
	username, encoded = path[:i], path[i+1:]
	if strings.ContainsAny(encoded, "/ ") {
		return "", keymodel.Card{}, "", bad
	}
	card, err = keymodel.DecodeCard(encoded)
	if err != nil {
		return "", keymodel.Card{}, "", errors.New(i18n.T("tui.err_qr_key_invalid"))
	}
	return username, card, encoded, nil
}

// CardIdentity returns the identity key a card names: the legacy one when
// present, the root's Ed25519 half otherwise.
func CardIdentity(card keymodel.Card) []byte {
	if len(card.Legacy.Identity) == 32 {
		return card.Legacy.Identity
	}
	return card.Root.Sign.Ed
}

// DaysSince returns the calendar days between the local date of t and
// today (0 = today, 1 = yesterday), never elapsed hours. A future or zero
// t returns 0.
func DaysSince(t time.Time) int {
	if t.IsZero() {
		return 0
	}
	now := time.Now().Local()
	t = t.Local()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, now.Location())
	diff := int(today.Sub(day).Hours() / 24)
	if diff < 0 {
		return 0
	}
	return diff
}

// FormatLocalTimestamp formats a local clock time as "2006-01-02 15:04".
func FormatLocalTimestamp(t time.Time) string {
	return t.Local().Format("2006-01-02 15:04")
}

// TrustTag is the label of a contact's trust level: danger (someone else
// may speak as the contact) prevails, then verification and introducer.
func TrustTag(danger, verified bool, introducedBy string) string {
	switch {
	case danger:
		return i18n.T("tui.contact_danger_tag")
	case verified && introducedBy != "":
		return fmt.Sprintf(i18n.T("tui.trust_verified_introduced"), introducedBy)
	case verified:
		return i18n.T("tui.contact_verified_tag")
	case introducedBy != "":
		return fmt.Sprintf(i18n.T("tui.trust_introduced"), introducedBy)
	default:
		return i18n.T("tui.contact_unverified_tag")
	}
}

// SelfInfoLines are the /cnt-info lines for one's own identity.
func SelfInfoLines(username, uri, addr string) []string {
	lines := []string{
		fmt.Sprintf(i18n.T("tui.my_info_header"), username),
		"  uri:   " + uri,
	}
	if addr != "" {
		lines = append(lines, "  addr:  "+addr)
	}
	return lines
}

// InfoContact is what the /cnt-info lines of a contact show.
type InfoContact struct {
	DisplayName string
	Username    string
	URI         string
	Addr        string
	LocalName   string
	IdentityPub []byte
	// IntroducedBy is the introducer's network name as stored, IntroducerName
	// its display name when the introducer is a known contact.
	IntroducedBy    string
	IntroducedByPub []byte
	IntroducerName  string
	Verified        bool
	// TrustTag is the already rendered trust label (TrustTag, styled by the
	// caller where the platform colors it).
	TrustTag   string
	LastSeenAt time.Time
	// SeenByPeer: nil never confirmed in this process, false no
	// confirmation despite repeated attempts, true confirmed at
	// SeenByPeerAt.
	SeenByPeer   *bool
	SeenByPeerAt time.Time
}

// ContactInfoLines are the /cnt-info lines for a contact; myPub is one's
// own root key, for the safety code.
func ContactInfoLines(c InfoContact, myPub []byte) []string {
	lines := []string{
		fmt.Sprintf(i18n.T("tui.contact_info_header"), c.DisplayName, c.Username),
		"  uri:   " + c.URI,
		"  addr:  " + c.Addr,
	}
	if c.LocalName != "" {
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_local_name"), c.LocalName))
	}
	if c.IntroducedBy != "" || len(c.IntroducedByPub) > 0 {
		introducer := c.IntroducedBy
		if c.IntroducerName != "" {
			introducer = c.IntroducerName
		}
		if len(c.IntroducedByPub) >= 4 {
			introducer += " ·" + hex.EncodeToString(c.IntroducedByPub[:4])
		}
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_introduced_by"), introducer))
	}
	if len(c.IdentityPub) == 32 && len(myPub) == 32 {
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_safety_code"), shared.SafetyCode(myPub, c.IdentityPub)))
	}
	lines = append(lines, fmt.Sprintf(i18n.T("tui.info_trust_status"), c.TrustTag))
	if c.LastSeenAt.IsZero() {
		lines = append(lines, i18n.T("tui.info_last_seen_never"))
	} else if d := DaysSince(c.LastSeenAt); d > 0 {
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_last_seen"), d, FormatLocalTimestamp(c.LastSeenAt)))
	} else {
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_last_seen_today"), FormatLocalTimestamp(c.LastSeenAt)))
	}
	switch {
	case c.SeenByPeer == nil:
		lines = append(lines, i18n.T("tui.info_seen_by_peer_never"))
	case !*c.SeenByPeer:
		lines = append(lines, i18n.T("tui.info_seen_by_peer_no_confirmation"))
	case DaysSince(c.SeenByPeerAt) > 0:
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_seen_by_peer_at"), DaysSince(c.SeenByPeerAt), FormatLocalTimestamp(c.SeenByPeerAt)))
	default:
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_seen_by_peer_today"), FormatLocalTimestamp(c.SeenByPeerAt)))
	}
	return lines
}
