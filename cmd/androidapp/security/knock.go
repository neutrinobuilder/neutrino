package security

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// Dispatch routes an incoming knock by Type, as the knockMsg case in
// tui.go. Types other than "" (room knock/invite) are handled here and
// never reach the incoming invite list. An empty or unknown Type returns
// true (telling the caller, netboot.Start, to queue it with
// st.AddPendingKnock) only if k.GroupID != "": a real group or two-member
// room invite always sets GroupID, and a knock with an empty GroupID
// (malformed, or of a future type not handled here) must not be shown as
// an invite (same guard on desktop, tui.go, knockMsg default case).
func Dispatch(ctx context.Context, st *appstate.State, k shared.KnockPayload) (isRoomInvite bool) {
	// A knock still in flight when the session closes (/quit, nuke) is
	// dropped: its handlers read the session's identity.
	if ctx.Err() != nil || st.KS == nil {
		return false
	}
	// Any inbound knock proves our hidden service is reachable from
	// outside, not only the self_probe we send ourselves: the equivalent
	// of m.torIn = true at every knockMsg on the desktop TUI.
	st.SetTorIn()
	switch k.Type {
	case "probe_ping":
		applyProbePing(st, k)
	case "probe_ack":
		applyProbeAck(st, k)
	case "self_probe":
		// Sent to ourselves by SelfProbe: its arrival (SetTorIn above) is
		// all it carries.
	case "invite_declined":
		applyInviteDeclined(st, k)
	case "wake":
		applyWake(st, k)
	case "root_rotate":
		// The substitution of a contact's root rides in the knock's
		// envelope: the keystore applied it or keeps it waiting while
		// opening the knock (Keystore.OnContactRoot).
	case "root_rotate_ack":
		applyRootRotateAck(st, k)
	case "device_sync":
		applyDeviceSync(st, k)
	case "device_sync_ack":
		applyDeviceSyncAck(st, k)
	case "contact_tombstone":
		applyContactTombstone(st, k)
	case "contact_tombstone_ack":
		applyContactTombstoneAck(st, k)
	case keystore.MemberDangerType:
		if room := st.RoomByGroupID(k.GroupID); room != nil && k.Danger != nil {
			room.ApplyDangerNotice(k.FromIdentityPub, *k.Danger)
		}
	case "graph_news":
		// Its news was applied to the sender's graph when the knock was
		// opened; a device of the sender may have become valid.
		st.RetryQueued()
	default:
		return k.GroupID != ""
	}
	return false
}

// applyWake receives a light "wake" packet, as the "wake" case in tui.go
// (knockMsg): a peer sees us "red" in room k.GroupID and asks us to retry
// the connection, useful when our side looks healthy but is not from the
// other side. Fire-and-forget: no answer, no effect if the room is not (or
// no longer) open here, or if a frame arrived on it recently (see
// chat.RoomState.TriggerReconnectOnWake).
func applyWake(st *appstate.State, k shared.KnockPayload) {
	if k.GroupID == "" {
		return
	}
	room := st.RoomByGroupID(k.GroupID)
	if room == nil {
		return
	}
	room.TriggerReconnectOnWake()
}

// applyInviteDeclined records the rejection of a group invite, as the
// "invite_declined" case in tui.go (knockMsg), so the host learns about
// it. If the last invitee still pending has now answered (all declined,
// nobody joined), the host is asked at once instead of waiting for the
// separate timeout of screens.ConnectRoom.
func applyInviteDeclined(st *appstate.State, k shared.KnockPayload) {
	if k.GroupID == "" {
		return
	}
	room := st.RoomByGroupID(k.GroupID)
	if room == nil {
		return
	}
	// Only a member actually invited to this room can decline it,
	// identified by its identity key, never by the declared username.
	key := client.MemberKeyOf(k.FromIdentityPub)
	if key == "" || !slices.Contains(room.InvitedKeys(), key) {
		return
	}
	room.SetMemberState(key, "declined")
	room.AppendLine(&chat.Line{System: true, Text: fmt.Sprintf(i18n.T("android.invite_declined_received"), room.MemberName(key))})
	if !room.AnyoneJoined() && room.AllInvitedDeclined() && room.TryMarkNoJoinPrompted() && room.OnNoJoinPrompt != nil {
		room.OnNoJoinPrompt()
	}
}

// probeAckIfMatch sends a probe_ack to the sender of an incoming knock
// ONLY if the sender is a known contact with matching key and address:
// the two-way reachability signal ("seen by") behind probe_ping (the
// dedicated ping, see applyProbePing), as probeAckCmdFor in tui.go.
//
// Once past the guard below, the arrival of the knock ALREADY proves the
// sender reached us, i.e. it sees us, whether or not OUR answer (the ack
// below) reaches it in turn: the two directions are asymmetric and are
// recorded independently (see appstate.State.contactSeenByPeer).
func probeAckIfMatch(st *appstate.State, k shared.KnockPayload) {
	if len(k.FromIdentityPub) != 32 {
		return
	}
	contact, ok := st.KS.GetContactByPub(k.FromIdentityPub)
	if !ok {
		return // unknown contact: never answer
	}
	fromPub := ed25519.PublicKey(k.FromIdentityPub)
	if !contactDeviceAddr(st, contact.IdentityPub, k.FromAddr) {
		return
	}
	st.SetContactSeenByPeer(contact.IdentityPub)
	dial := st.Transport.DialContext
	myUsername := st.KS.Username
	myPub := st.KS.IdentityPubKey()
	myPriv := st.KS.IdentityPrivKey()
	go sendProbeAck(st.KS.SealKnockTo, dial, k.FromAddr, fromPub, contact.MLKEMPub, myUsername, myPub, myPriv)
}

// contactDeviceAddr reports whether addr is the address of one of the
// devices of contact pub, as contactDeviceAddr in tui.go.
func contactDeviceAddr(st *appstate.State, pub []byte, addr string) bool {
	if addr == "" {
		return false
	}
	if addr == st.AddressFromPub(pub) {
		return true
	}
	for _, a := range st.KS.ContactAddresses(pub) {
		if a == addr {
			return true
		}
	}
	return false
}

// applyProbePing handles an incoming "probe_ping" knock, the dedicated
// reachability ping sent by Once() to every online contact at each cycle
// (~ActiveInterval, configurable) and by hand through /cnt-active, as
// applyProbePing in tui.go. No key or rotation logic here: it only answers
// with probe_ack.
func applyProbePing(st *appstate.State, k shared.KnockPayload) {
	probeAckIfMatch(st, k)
}

// applyProbeAck updates the last "seen by" time, as applyProbeAck in
// tui.go.
func applyProbeAck(st *appstate.State, k shared.KnockPayload) {
	if len(k.FromIdentityPub) != 32 {
		return
	}
	contact, ok := st.KS.GetContactByPub(k.FromIdentityPub)
	if !ok {
		return
	}
	if line, ok := st.KS.NoteClock(k.FromIdentityPub, k.Now); ok {
		st.AppendConsoleError(line)
	}
	now := time.Now()
	st.KS.UpdateContactByPub(contact.IdentityPub, func(c *keystore.Contact) { c.LastAckAt = now })
	_ = st.SaveKS()
	st.SetContactSeenByPeer(contact.IdentityPub)
	st.FireContactsTick()
	st.RetryQueued()
}

// applyRootRotateAck handles an incoming "root_rotate_ack" knock: a contact
// confirms it applied OUR latest root rotation. Fire-and-forget, no
// signature to check (the knock's mutuality tag already proves it holds the
// current key). As applyRootRotateAck in tui.go.
func applyRootRotateAck(st *appstate.State, k shared.KnockPayload) {
	if len(k.FromIdentityPub) != ed25519.PublicKeySize {
		return
	}
	if st.KS.AckRootRotationContact(k.FromIdentityPub) {
		_ = st.SaveKS()
	}
	st.KS.MaybeFinalizeRootRotation()
}

// applyDeviceSync handles an incoming "device_sync" knock from one of our
// sibling devices: a remote address book sync. As applyDeviceSync in
// tui.go.
func applyDeviceSync(st *appstate.State, k shared.KnockPayload) {
	if k.DeviceSync == nil || st.KS == nil {
		return
	}
	myDeviceID := st.KS.DeviceID
	fromAddr := k.FromAddr
	fromUsername := k.FromUsername
	canAck := st.Transport != nil && fromAddr != ""

	if len(k.DeviceSync.SyncData) > 0 {
		syncData := k.DeviceSync.SyncData
		rows, err := mergeSyncedContacts(st, syncData)
		if err != nil {
			return
		}
		if canAck {
			dial := st.Transport.DialContext
			if len(rows) > 0 {
				if payload, perr := devicenet.ContactTombstoneKnock(st.KS, fromAddr, rows); perr == nil {
					go client.PostDeviceSync(context.Background(), dial, fromAddr, payload, probeCfg.KnockHttpTimeoutDuration()) //nolint:errcheck
				}
			}
			pub := st.KS.IdentityPubKey()
			kp := shared.KnockPayload{
				Type:            "device_sync_ack",
				FromUsername:    st.KS.Username,
				FromIdentityPub: pub,
				TargetDeviceID:  myDeviceID,
			}
			if ackSyncData, err := devicenet.DeviceSyncData(st.Session); err == nil {
				kp.DeviceSync = &shared.DeviceSyncPayload{SyncData: ackSyncData}
			}
			go postDeviceSyncTagged(dial, fromAddr, st.KS, kp)
		}
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.device_sync_contacts_received"), fromUsername))
	}
}

// applyDeviceSyncAck handles an incoming "device_sync_ack" knock: a
// sibling device brings back ITS address book (two-way exchange of a sync
// we asked for). As applyDeviceSyncAck in tui.go.
func applyDeviceSyncAck(st *appstate.State, k shared.KnockPayload) {
	if k.DeviceSync != nil && len(k.DeviceSync.SyncData) > 0 {
		rows, err := mergeSyncedContacts(st, k.DeviceSync.SyncData)
		if err == nil {
			if len(rows) > 0 && st.Transport != nil && k.FromAddr != "" {
				if payload, perr := devicenet.ContactTombstoneKnock(st.KS, k.FromAddr, rows); perr == nil {
					go client.PostDeviceSync(context.Background(), st.Transport.DialContext, k.FromAddr, payload, probeCfg.KnockHttpTimeoutDuration()) //nolint:errcheck
				}
			}
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.device_sync_contacts_received"), k.FromUsername))
		}
	}
}

// applyContactTombstone handles a "contact_tombstone" knock from a
// sibling device: adopts the carried rows (deleting any matching live
// contact) and replies with a "contact_tombstone_ack" carrying what was
// adopted.
func applyContactTombstone(st *appstate.State, k shared.KnockPayload) {
	if k.ContactTombstone == nil || len(k.ContactTombstone.Rows) == 0 || st.Session == nil {
		return
	}
	var rows []keystore.DeletedContact
	if err := json.Unmarshal(k.ContactTombstone.Rows, &rows); err != nil {
		return
	}
	acked := devicenet.ApplyTombstoneReplies(st.Session, st.KsPath, rows)
	st.FireContactsTick()
	if len(acked) == 0 || st.Transport == nil || k.FromAddr == "" {
		return
	}
	ackedJSON, err := json.Marshal(acked)
	if err != nil {
		return
	}
	if payload, err := devicenet.ContactTombstoneAckKnock(st.KS, k.FromAddr, ackedJSON); err == nil {
		go client.PostDeviceSync(context.Background(), st.Transport.DialContext, k.FromAddr, payload, probeCfg.KnockHttpTimeoutDuration()) //nolint:errcheck
	}
}

// applyContactTombstoneAck handles a "contact_tombstone_ack" knock:
// records, on this identity's own tombstone rows, that the sender
// adopted every IdentityPub it acked.
func applyContactTombstoneAck(st *appstate.State, k shared.KnockPayload) {
	if k.ContactTombstone == nil || len(k.ContactTombstone.Acked) == 0 || st.Session == nil {
		return
	}
	var acked [][]byte
	if err := json.Unmarshal(k.ContactTombstone.Acked, &acked); err != nil {
		return
	}
	devicenet.ConfirmTombstoneAcked(st.Session, st.KsPath, acked, k.TargetDeviceID)
}
