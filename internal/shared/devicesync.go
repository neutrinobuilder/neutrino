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

// DeviceSyncPayload travels inside KnockPayload.DeviceSync for the
// "device_sync"/"device_sync_ack" knocks, a my-device→my-device channel
// addressed via Keystore.SiblingAddress(targetDeviceID) instead of
// through a contact.
// Carries a remote address-book sync (SyncData, JSON of
// indoor.SyncPayload, the same payload already used by "indoor" LAN
// sync, here over a different transport; package internal/shared does
// not import internal/indoor to avoid an import cycle, the caller
// marshals/unmarshals it). A root rotation never travels here: it
// reaches the other devices in a rotation blob of the device channel,
// encrypted to each one's device key for the identity.
//
// No signature of its own: the whole KnockPayload is already inside the
// knock sealed to the receiving device and signed by the sending one,
// which must be a valid device of this same identity.
type DeviceSyncPayload struct {
	SyncData []byte `json:"sync_data,omitempty"`
}
