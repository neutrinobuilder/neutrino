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

package keystore

import (
	"crypto/ed25519"
	"crypto/rand"

	"neutrino/internal/shared"
)

// NewDecoyContact builds one fabricated contact for duress's mirrored
// address book: a name from DecoyContactName (primaryLang and the decoy
// name parameters), a random identity key, and relationship key material
// of the same shape as a real contact's Devices[""] entry, never used
// for any handshake.
func NewDecoyContact(primaryLang, secondaryLangsCSV string, secondaryPct, intlPct, initialPct int, existingFirstNames map[string]bool) Contact {
	genderByte := make([]byte, 1)
	rand.Read(genderByte)
	female := genderByte[0]%2 == 0
	username, localName := DecoyContactName(primaryLang, secondaryLangsCSV, secondaryPct, intlPct, initialPct, female, existingFirstNames)

	identityPub := make([]byte, ed25519.PublicKeySize)
	rand.Read(identityPub)
	contact := Contact{Username: username, LocalName: localName, IdentityPub: identityPub}

	identKey, err := shared.GenerateRelSigningKey()
	if err != nil {
		return contact
	}
	contentKey, err := shared.GenerateRelSigningKey()
	if err != nil {
		return contact
	}
	contact.Devices = map[string]*DeviceRelation{
		"": {
			RelIdentityPriv:      identKey.Priv,
			RelIdentityMLKEMPriv: identKey.MLKEMSeed,
			RelIdentityMLDSAPriv: identKey.MLDSASeed,
			RelContentPriv:       contentKey.Priv,
			RelContentMLKEMPriv:  contentKey.MLKEMSeed,
			RelContentMLDSAPriv:  contentKey.MLDSASeed,
		},
	}
	return contact
}
