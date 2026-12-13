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
	"bytes"
	"context"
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
// its address book and tombstones, this device's record, its known and
// nuked devices and this device's sibling entries.
func DeviceSyncData(session *keystore.UnlockedSlot) ([]byte, error) {
	ks := session.Identity
	siblings, _, err := session.SiblingSyncEntries()
	if err != nil {
		return nil, err
	}
	return json.Marshal(indoor.SyncPayload{
		Contacts:        ks.SiblingContactsSnapshot(),
		Device:          session.OwnBoundRecord(),
		KnownDevices:    ks.KnownDevicesSnapshot(),
		Siblings:        siblings,
		DeletedContacts: ks.DeletedContactsSnapshot(),
		News:            ks.OwnNews(),
	})
}

// IdentityUpdateData returns the state of session's identity sent to
// the siblings in an identity update: its address book and tombstones,
// this device's record, its known and nuked devices.
func IdentityUpdateData(session *keystore.UnlockedSlot) ([]byte, error) {
	ks := session.Identity
	return json.Marshal(indoor.SyncPayload{
		Contacts:        ks.SiblingContactsSnapshot(),
		Device:          session.OwnBoundRecord(),
		KnownDevices:    ks.KnownDevicesSnapshot(),
		DeletedContacts: ks.DeletedContactsSnapshot(),
		News:            ks.OwnNews(),
	})
}

// DecoyContact builds one fabricated contact for duress's mirrored
// address book, shaped by cfg.
func DecoyContact(cfg config.Config, existingFirstNames map[string]bool) keystore.Contact {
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
// identity from a sibling device, into the sibling list and, from a
// sibling valid in the network, into the identity (tombstones, then
// contacts, known devices), and saves; cfg shapes the decoy contacts mirrored in duress.
// rejectedRows is the JSON of the tombstone rows of the contacts
// skipped because this identity deleted them, nil if none; onJoin runs
// for every device that entered the sibling list, onBack for every
// silent sibling the data brought back.
func MergeSyncData(session *keystore.UnlockedSlot, ksPath string, cfg config.Config, data []byte, onJoin func(keystore.SiblingJoin), onBack func(id []byte)) (rejectedRows []byte, joined bool, err error) {
	ks := session.Identity
	var p indoor.SyncPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, false, err
	}
	// The sibling network first: its entries are checked by the network
	// graph. The rest of the identity's state is taken only from a
	// sender the network holds valid.
	if len(p.Siblings) > 0 {
		joins, backs, err := session.MergeSiblings(ksPath, p.Siblings)
		if err != nil {
			return nil, false, err
		}
		for _, j := range joins {
			if onJoin != nil {
				onJoin(j)
			}
		}
		for _, id := range backs {
			if onBack != nil {
				onBack(id)
			}
		}
		joined = true
	}
	if !ks.IsDuress && session.SiblingStates()[string(p.Device.DeviceID)] != keystore.SiblingValid {
		return nil, joined, nil
	}
	// Tombstones first: a contact deleted on the sender is emptied here,
	// and a live copy arriving in the same payload is refused by the
	// row just adopted.
	if len(p.DeletedContacts) > 0 {
		ApplyTombstoneReplies(session, ksPath, withLocalReadds(ks, p.DeletedContacts))
	}
	var added int
	var rejected [][]byte
	if ks.IsDuress {
		added, _, rejected, err = session.AddPlainContacts(p.Contacts)
		if err != nil {
			return nil, false, err
		}
	} else {
		var duressIdx int
		var duressKi, duressPlain []byte
		added, _, rejected, duressIdx, duressKi, duressPlain, err = session.AddMirroredContacts(p.Contacts, func(existingFirstNames map[string]bool) keystore.Contact {
			return DecoyContact(cfg, existingFirstNames)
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
		ks.MergeKnownDevices([]keystore.DeviceRecord{p.Device}, session.BindingCheck())
		TakeFromSibling(session, p.Device, p.News)
	}
	ks.MergeKnownDevices(p.KnownDevices, session.BindingCheck())
	_, _ = session.EndorseCodeConfirmed("")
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

// withLocalReadds returns rows with each ReaddedAt raised to the
// ReaddedAt of the matching live contact of ks, when later: a contact
// re-added here after the sender's deletion keeps its re-add, and the
// adopted row does not apply to it.
func withLocalReadds(ks *keystore.Keystore, rows []keystore.DeletedContact) []keystore.DeletedContact {
	live := ks.ContactsSnapshot()
	out := make([]keystore.DeletedContact, len(rows))
	for i, row := range rows {
		for _, c := range live {
			if bytes.Equal(c.IdentityPub, row.IdentityPub) && c.ReaddedAt.After(row.ReaddedAt) {
				row.ReaddedAt = c.ReaddedAt
			}
		}
		out[i] = row
	}
	return out
}

// ContactTombstoneKnock builds a "contact_tombstone" knock of ks
// carrying rows (JSON of []keystore.DeletedContact) for the sibling
// device at addr.
func ContactTombstoneKnock(ks *keystore.Keystore, addr string, rows []byte) (string, error) {
	return ks.SealKnockTo(ks.IdentityPubKey(), addr, shared.KnockPayload{
		Type:             "contact_tombstone",
		FromUsername:     ks.Username,
		FromIdentityPub:  ks.IdentityPubKey(),
		ContactTombstone: &shared.ContactTombstonePayload{Rows: rows},
	})
}

// ApplyIdentityUpdates merges each identity update of session's
// identity, oldest first, sends the emitter the tombstone rows of the
// contacts this identity deleted, and reports each update (notify,
// with a Console line). cfg shapes the decoy contacts mirrored in
// duress.
func ApplyIdentityUpdates(ctx context.Context, session *keystore.UnlockedSlot, ksPath string, cfg config.Config, ups []keystore.Update, dial func(context.Context, string, string) (net.Conn, error), timeout time.Duration, notify func(line string)) {
	for _, up := range ups {
		rows, _, err := MergeSyncData(session, ksPath, cfg, up.Payload, nil, nil)
		if err != nil {
			client.Dbg("identity update: %v", err)
			continue
		}
		if len(rows) > 0 {
			addr := session.Identity.SiblingAddress(up.EmitterID)
			if payload, err := ContactTombstoneKnock(session.Identity, addr, rows); err == nil {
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
// entries to the device id hosting the same identity, at its identity
// address, so it adds this device to its sibling list.
func IntroduceToSibling(ctx context.Context, session *keystore.UnlockedSlot, dial func(context.Context, string, string) (net.Conn, error), id []byte, timeout time.Duration) {
	ks := session.Identity
	addr := ks.SiblingAddress(id)
	if addr == "" {
		return
	}
	syncData, err := DeviceSyncData(session)
	if err != nil {
		return
	}
	payload, err := ks.SealKnockTo(ks.IdentityPubKey(), addr, shared.KnockPayload{
		Type:            "device_sync",
		FromUsername:    ks.Username,
		FromIdentityPub: ks.IdentityPubKey(),
		TargetDeviceID:  id,
		DeviceSync:      &shared.DeviceSyncPayload{SyncData: syncData},
	})
	if err != nil {
		return
	}
	if err := client.PostDeviceSync(ctx, dial, addr, payload, timeout); err != nil {
		client.Dbg("introduce to sibling %x: %v", id, err)
	}
}
