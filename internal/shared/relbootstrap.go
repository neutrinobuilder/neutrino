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

package shared

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/json"
)

// RelPromotePayload is what a member of a room sends another when it
// explicitly decides (human action, /grp-promote) to become its contact:
// its identity card (keymodel.Card, encoded), the time, and its device's
// hybrid signature over both and the room (keymodel.PromoteMsg, encoded
// with keymodel.EncodeSig), checked against the device the host showed
// for that member. Without the signature a malicious host, which knows
// every member's session key, could hand a member a card of its own
// choosing.
type RelPromotePayload struct {
	Card string `json:"card"`
	Ts   string `json:"ts"`
	Sig  string `json:"sig"`
}

// EncryptRelPromote encrypts p toward the recipient's session in the room
// (SessionPub/MLKEMPub, from init/user_joined), the same hybrid scheme as
// sender_key; DecryptRelPromote reverses it.
func EncryptRelPromote(recipientSessionPub *ecdh.PublicKey, recipientMLKEMPub *mlkem.EncapsulationKey768, p RelPromotePayload) (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return HybridECIESEncrypt(recipientSessionPub, recipientMLKEMPub, data)
}

func DecryptRelPromote(mySessionPriv *ecdh.PrivateKey, myMLKEMPriv *mlkem.DecapsulationKey768, payload string) (RelPromotePayload, error) {
	data, err := HybridECIESDecrypt(mySessionPriv, myMLKEMPriv, payload)
	if err != nil {
		return RelPromotePayload{}, err
	}
	var p RelPromotePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return RelPromotePayload{}, err
	}
	return p, nil
}
