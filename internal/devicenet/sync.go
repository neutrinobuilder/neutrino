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

package devicenet

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/indoor"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// DeviceSyncData returns the device_sync payload of session's identity:
// its address book, this device's record, its known and nuked devices
// and this device's sibling entries.
func DeviceSyncData(session *keystore.UnlockedSlot) ([]byte, error) {
	ks := session.Identity
	siblings, _, err := session.SiblingSyncEntries()
	if err != nil {
		return nil, err
	}
	return json.Marshal(indoor.SyncPayload{
		Contacts:        ks.SiblingContactsSnapshot(),
		Device:          ks.OwnDeviceRecord(),
		KnownDevices:    ks.KnownDevicesSnapshot(),
		NukedDevicePubs: ks.NukedDevicePubsSnapshot(),
		Siblings:        siblings,
	})
}

// IdentityUpdateData returns the state of session's identity sent to
// the siblings in an identity update: its address book, this device's
// record, its known and nuked devices.
func IdentityUpdateData(session *keystore.UnlockedSlot) ([]byte, error) {
	ks := session.Identity
	return json.Marshal(indoor.SyncPayload{
		Contacts:        ks.SiblingContactsSnapshot(),
		Device:          ks.OwnDeviceRecord(),
		KnownDevices:    ks.KnownDevicesSnapshot(),
		NukedDevicePubs: ks.NukedDevicePubsSnapshot(),
	})
}

// decoyContact builds one fabricated contact for duress's mirrored
// address book, shaped by cfg.
func decoyContact(cfg config.Config, existingFirstNames map[string]bool) keystore.Contact {
	return keystore.NewDecoyContact(cfg.Lang, cfg.DecoySecondaryLangs, cfg.DecoySecondaryLangPct, cfg.DecoyIntlPct, cfg.DecoyInitialPct, existingFirstNames)
}

// RejectedTombstoneRows resolves each IdentityPub in rejected (from
// keystore.UnlockedSlot.AddMirroredContacts) to its full tombstone row,
// ready to send back to whoever sent the now-rejected live contact.
func RejectedTombstoneRows(ks *keystore.Keystore, rejected [][]byte) []keystore.DeletedContact {
	var rows []keystore.DeletedContact
	for _, pub := range rejected {
		if row, ok := ks.DeletedContactRow(pub); ok {
			rows = append(rows, row)
		}
	}
	return rows
}

// MergeSyncData merges data, an indoor.SyncPayload of session's
// identity from a sibling device, into the identity and the sibling
// list, and saves; cfg shapes the decoy contacts mirrored in duress.
// rejectedRows is the JSON of the tombstone rows of the contacts
// skipped because this identity deleted them, nil if none; onJoin runs
// for every device that entered the sibling list.
func MergeSyncData(session *keystore.UnlockedSlot, ksPath string, cfg config.Config, data []byte, onJoin func(keystore.SiblingJoin)) (rejectedRows []byte, joined bool, err error) {
	ks := session.Identity
	var p indoor.SyncPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, false, err
	}
	var added int
	var rejected [][]byte
	if ks.IsDuress {
		added, _, rejected, err = session.AddPlainContacts(p.Contacts, p.Device.DevicePub)
		if err != nil {
			return nil, false, err
		}
	} else {
		var duressIdx int
		var duressKi, duressPlain []byte
		added, _, rejected, duressIdx, duressKi, duressPlain, err = session.AddMirroredContacts(p.Contacts, p.Device.DevicePub, func(existingFirstNames map[string]bool) keystore.Contact {
			return decoyContact(cfg, existingFirstNames)
		})
		if err != nil {
			return nil, false, err
		}
		if added > 0 {
			if err := session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain); err != nil {
				return nil, false, err
			}
		}
	}
	if len(p.Device.DeviceID) > 0 {
		ks.AppendKnownDevice(p.Device)
	}
	ks.MergeKnownDevices(p.KnownDevices)
	ks.MergeNukedDevicePubs(p.NukedDevicePubs)
	if len(p.Siblings) > 0 {
		joins, err := session.MergeSiblings(ksPath, p.Siblings)
		if err != nil {
			return nil, false, err
		}
		for _, j := range joins {
			if onJoin != nil {
				onJoin(j)
			}
		}
		joined = true
	}
	if added == 0 || ks.IsDuress {
		if err := session.SaveSlot(ksPath); err != nil {
			return nil, false, err
		}
	}
	rows := RejectedTombstoneRows(ks, rejected)
	if len(rows) == 0 {
		return nil, joined, nil
	}
	rowsJSON, err := json.Marshal(rows)
	if err != nil {
		return nil, joined, err
	}
	return rowsJSON, joined, nil
}

// ContactTombstoneKnock builds a "contact_tombstone" knock of ks
// carrying rows (JSON of []keystore.DeletedContact) for a sibling
// device.
func ContactTombstoneKnock(ks *keystore.Keystore, rows []byte) (string, error) {
	priv := ks.IdentityPrivKey()
	pub := priv.Public().(ed25519.PublicKey)
	tag, err := shared.KnockDHTag(priv, pub)
	if err != nil {
		return "", err
	}
	kp := shared.KnockPayload{
		Type:             "contact_tombstone",
		FromUsername:     ks.Username,
		FromIdentityPub:  pub,
		ContactTombstone: &shared.ContactTombstonePayload{Rows: rows},
	}
	return shared.EncryptKnockWithTag(pub, nil, kp, tag)
}

// ApplyIdentityUpdates merges each identity update of session's
// identity, oldest first, sends the emitter the tombstone rows of the
// contacts this identity deleted, and reports each update (notify,
// with a Console line). cfg shapes the decoy contacts mirrored in
// duress.
func ApplyIdentityUpdates(ctx context.Context, session *keystore.UnlockedSlot, ksPath string, cfg config.Config, ups []keystore.Update, dial func(context.Context, string, string) (net.Conn, error), addressFromPub func(ed25519.PublicKey) string, timeout time.Duration, notify func(line string)) {
	for _, up := range ups {
		rows, _, err := MergeSyncData(session, ksPath, cfg, up.Payload, nil)
		if err != nil {
			client.Dbg("identity update: %v", err)
			continue
		}
		if len(rows) > 0 {
			if payload, err := ContactTombstoneKnock(session.Identity, rows); err == nil {
				addr := addressFromPub(session.Identity.SiblingNetworkPub(up.EmitterID))
				go func() {
					if err := client.PostDeviceSync(ctx, dial, addr, payload, timeout); err != nil {
						client.Dbg("identity update: tombstone to %x: %v", up.EmitterID, err)
					}
				}()
			}
		}
		if notify != nil {
			notify(i18n.T("tui.identity_update_applied", SiblingLabel(session, up.EmitterID), up.Counter, up.Ts.Local().Format("2006-01-02 15:04")))
		}
	}
}

// IntroduceToSibling sends a device_sync carrying this device's sibling
// entries to the device id hosting the same identity, at its address
// derived from the identity's root, so it adds this device to its
// sibling list.
func IntroduceToSibling(ctx context.Context, session *keystore.UnlockedSlot, dial func(context.Context, string, string) (net.Conn, error), addressFromPub func(ed25519.PublicKey) string, id []byte, timeout time.Duration) {
	ks := session.Identity
	priv := ks.IdentityPrivKey()
	pub := priv.Public().(ed25519.PublicKey)
	tag, err := shared.KnockDHTag(priv, pub)
	if err != nil {
		return
	}
	syncData, err := DeviceSyncData(session)
	if err != nil {
		return
	}
	payload, err := shared.EncryptKnockWithTag(pub, nil, shared.KnockPayload{
		Type:            "device_sync",
		FromUsername:    ks.Username,
		FromIdentityPub: pub,
		TargetDeviceID:  id,
		DeviceSync:      &shared.DeviceSyncPayload{SyncData: syncData},
	}, tag)
	if err != nil {
		return
	}
	addr := addressFromPub(ks.SiblingNetworkPub(id))
	if err := client.PostDeviceSync(ctx, dial, addr, payload, timeout); err != nil {
		client.Dbg("introduce to sibling %x: %v", id, err)
	}
}

// HostedElsewhere reports whether a sibling device not marked nuked
// also hosts ks's identity (KnownDevices).
func HostedElsewhere(ks *keystore.Keystore) bool {
	for _, rec := range ks.KnownDevicesSnapshot() {
		if !ks.IsDeviceNuked(rec.DevicePub) {
			return true
		}
	}
	return false
}
