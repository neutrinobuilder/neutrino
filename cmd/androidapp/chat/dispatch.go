// dispatch.go is the headless form (no bubbletea dependency) of the logic
// of internal/client/tui/tui.go: handleRoomMsg ("message"/"user_joined"/
// "user_left"/"sender_key"/"init" cases) and parseMessage. Same frame
// interpretation, same self-echo handling (TakeSentText), msg_id as a
// decimal string on the wire.
package chat

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// decodeMLKEMPubField extracts and decodes the "mlkem_pub" field (base64,
// from json.Marshal of a []byte on the server) of a raw userInfo/
// wsUserJoined entry; see HandshakeResult.PeerMLKEMPub and the twin
// function in internal/client/tui/tui.go.
func decodeMLKEMPubField(raw map[string]any) []byte {
	s, _ := raw["mlkem_pub"].(string)
	if s == "" {
		return nil
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return dec
}

// groupMemberAddedPrefix marks a system broadcast (normal SenderKey
// channel, Client.Send, not the file/contact card pipeline) announcing a
// new member added to an open group through /grp-add-member. Same protocol
// as groupMemberAddedPrefix in internal/client/tui/tui.go, kept in sync by
// hand (desktop and Android share no UI package). The broadcast plaintext
// is groupMemberAddedPrefix + JSON(groupMemberAddedPayload).
const groupMemberAddedPrefix = "\x00GM\x00"

type groupMemberAddedPayload struct {
	Member shared.MemberInfo `json:"member"`
}

// DeviceTagOf is the tag that names device dev in a message header, as
// deviceTagOf in tui.go.
func DeviceTagOf(dev keymodel.DevicePub) string {
	id := dev.ID().String()
	return "DEV:" + id[len(id)-8:]
}

// SigStatus mirrors the desktop sigNone/sigPending/sigFailed/sigOK/sigOwn.
type SigStatus int

const (
	SigNone SigStatus = iota
	SigPending
	SigValid
	SigInvalid
	// SigOwn: our own self-echo, nothing to check, as sigOwn in tui.go.
	SigOwn
)

// Line is the headless equivalent of chatLine in tui.go: a displayable
// chat line, system (join/leave) or a real message.
type Line struct {
	System   bool
	Username string
	// FromKey is the member key of the sender; Username is only its
	// display label.
	FromKey   shared.HexKey
	Text      string
	Timestamp string
	Own       bool
	RawText   string
	SigStatus SigStatus

	// DeviceTag/DeviceTagNew, as chatLine.deviceTag/deviceTagNew in tui.go:
	// "DEV:xxxxxxxx" (last 8 hex digits of the id of the device that signed
	// the message), set only for a valid signature; DeviceTagNew marks a
	// contact's device other than the one it last wrote from,
	// informational only.
	DeviceTag    string
	DeviceTagNew bool

	MsgID uint64 // non-zero only for our own sent broadcast messages; used to track ACKs
	// MsgSeq: the sender's external sequence (Client.outMsgSeq, "mseq" on the
	// wire), never reset by a sender_key rotation unlike the ratchet idx, as
	// chatLine.msgSeq in tui.go.
	MsgSeq uint64
	// GSeq: ROOM-wide global sequence number (wsRawMsgData.GSeq,
	// roomDelivery), assigned by the server on arrival, unique in the room, as
	// chatLine.gseq in tui.go. For our own messages it comes with the
	// self-echo (the same reliable per-contact queue as anyone else, never a
	// separate frame).
	GSeq uint64
	// ReplyTo: gseq of the message this one replies to (sealedMsg.RT), 0 if
	// none, as chatLine.replyTo in tui.go.
	ReplyTo uint64
	// AckedBy lists the member keys of those who confirmed receipt ("msg_ack"
	// frame, resolved from from_user_id through Cli.LookupMemberKey), so the
	// UI can show WHO confirmed and who did not, not only how many, as
	// chatLine.ackedBy in tui.go.
	AckedBy map[shared.HexKey]bool

	// Invite, if not nil, makes this row also draw an "Accept" button
	// (screens/room_tab.go).
	Invite *shared.KnockPayload
}

// Event is the result of Dispatch: at most one line to add, a change in
// the member list, or the update of the ack state of one of our lines
// already shown (AckedLine; the UI finds it by MsgID, see room_tab.go).
// Lines: an arrival in the right order may unlock several buffered lines
// at once ("message" case); never set together with Line.
type Event struct {
	Line         *Line
	Lines        []*Line
	UsersChanged bool
	AckedLine    *Line
}

// Dispatch interprets a raw frame already read by RoomState.Listen,
// updating the internal state (Users, sender_key, peer registration) and
// returning what to show in the UI. The caller runs on a network
// goroutine: Dispatch only changes plain Go fields, never widgets; the
// caller does the rendering inside fyne.Do.
func (r *RoomState) Dispatch(raw map[string]any) Event {
	typ, _ := raw["type"].(string)

	switch typ {
	case "init":
		users, _ := raw["users"].([]any)
		var online []shared.HexKey
		for _, u := range users {
			um, _ := u.(map[string]any)
			uid, _ := um["user_id"].(string)
			key := r.registerMember(um)
			if key == "" {
				continue
			}
			if !slices.Contains(online, key) {
				online = append(online, key)
			}
			go r.SendSenderKeyLogged(uid, key)
		}
		r.usersMu.Lock()
		r.online = online
		r.usersMu.Unlock()
		r.refreshFileTransferPeer()
		// ForceReconnect (/grp-reconnect) schedules the rotation here, not
		// earlier: only NOW does r.Cli.peerSessionPubs (just refilled by the
		// RegisterSessionPub calls above) reflect who is present.
		if r.rekeyOnNextInit.CompareAndSwap(true, false) {
			go func() {
				if err := r.Cli.RotateSenderKey(r.Ctx); err == nil {
					r.ResetSenderKeySent()
				}
			}()
		}
		go r.FlushOutbox()
		return Event{UsersChanged: true}

	case "member":
		uid, _ := raw["user_id"].(string)
		member, _ := raw["member"].(string)
		if r.Cli.RegisterMember(uid, member) {
			r.retryPendingFileAnnounces(uid)
		}
		return Event{}

	case "message":
		data, _ := raw["data"].(map[string]any)
		return Event{Lines: r.handleIncomingMessage(data)}

	case "user_joined":
		uid, _ := raw["user_id"].(string)
		key := r.registerMember(raw)
		if key == "" {
			return Event{}
		}
		// A member just in: the members in danger are reported again.
		r.dangerMu.Lock()
		r.dangerSent = nil
		r.dangerMu.Unlock()
		r.retryPendingFileAnnounces(uid)
		r.addOnline(key)
		// A reconnected peer has a new session user_id: the earlier "send
		// succeeded" result (for the old user_id) proves nothing about the current
		// channel and must be redone.
		r.senderKeySentMu.Lock()
		delete(r.senderKeySent, key)
		r.senderKeySentMu.Unlock()
		go r.SendSenderKeyLogged(uid, key)
		// The case complementary to "init": here the OTHER side (e.g. the sender
		// of a file transfer in progress) has just reconnected with a new user_id
		// while THIS client stays connected; see the twin comment on
		// refreshFileTransferPeer in tui.go.
		r.refreshFileTransferPeer()
		return Event{UsersChanged: true, Line: &Line{System: true, Text: i18n.T("android.room_tab_user_joined", r.MemberName(key))}}

	case "user_left":
		uid, _ := raw["user_id"].(string)
		key := r.Cli.LookupMemberKey(uid)
		// Removes the session uid from the connected members (its chat
		// messages keep waiting on the member key, pending.go), after
		// reading key above, since resolving the member still needs it.
		r.Cli.UnregisterUser(uid)
		if key == "" {
			// Unknown or already superseded session (the member has
			// reconnected under a newer userID): nothing to update.
			return Event{}
		}
		r.removeOnline(key)
		reason, _ := raw["reason"].(string)
		if reason == "device_revoked" {
			// The host expelled a device no longer valid for its identity:
			// the sender_key changes and goes only to the members still
			// connected.
			r.SetMemberState(key, "lost")
			go func() {
				if err := r.Cli.RotateSenderKey(r.Ctx); err == nil {
					r.ResetSenderKeySent()
				}
			}()
			return Event{UsersChanged: true, Line: &Line{System: true, Text: i18n.T("android.room_tab_user_device_revoked", r.MemberName(key))}}
		}
		r.SetMemberState(key, reason)
		if reason == "banned" {
			// Removed from the room: nothing waits on it any more.
			r.Cli.ForgetMember(key)
		}
		// The reason, as the desktop TUI: a voluntary exit, a lost
		// connection, or a kick for a saturated delivery queue (never a
		// ban: the member reconnects on its own).
		leftKey := "android.room_tab_user_left"
		switch reason {
		case "lost":
			leftKey = "android.room_tab_user_left_lost"
		case "overloaded":
			leftKey = "android.room_tab_user_left_overloaded"
		}
		return Event{UsersChanged: true, Line: &Line{System: true, Text: i18n.T(leftKey, r.MemberName(key))}}

	case "msg_ack":
		fromUserID, _ := raw["from_user_id"].(string)
		msgID := parseMsgID(raw["msg_id"])
		if fromUserID == "" || msgID == 0 {
			return Event{}
		}
		// HandleAck updates the reliable delivery queue (pending.go) independently
		// of the AckedBy tracking below, as the twin block in tui.go ("msg_ack"
		// case).
		if r.Cli.HandleAck(fromUserID, msgID) {
			go r.Cli.FlushDeferredKeyDistributions(r.Ctx)
		}
		// Resolved through r.Cli (the same connection this msg_ack arrived on):
		// from_user_id is authenticated by the server (internal/server/ws.go:
		// FromUserID comes from the WS session, never from a field declared by the
		// client), so it can be trusted.
		key := r.Cli.LookupMemberKey(fromUserID)
		if key == "" {
			return Event{}
		}
		line := r.registerAck(msgID, key)
		if line == nil {
			return Event{}
		}
		return Event{AckedLine: line}

	case "sender_key":
		fromUserID, _ := raw["from_user_id"].(string)
		payload, _ := raw["payload"].(string)
		if fromUserID != "" && payload != "" {
			err := r.Cli.StorePeerSenderKey(fromUserID, payload)
			for _, old := range r.Cli.TakeRetiredKeyIDs() {
				delete(r.msgBuffer, old)
			}
			if err == nil {
				// Ack only on successful registration: the sender_key
				// travels on the reliable channel (Client.sendSenderKeyTo):
				// without confirmation the sender keeps retransmitting it
				// and keeps it pending toward us, holding back the next
				// key's distribution.
				if mid := parseMsgID(raw["msg_id"]); mid != 0 {
					cli, ctx := r.Cli, r.Ctx
					go func() { _ = cli.SendMsgAck(ctx, fromUserID, mid) }()
				}
				// Messages under this key may have arrived first and be
				// waiting in msgBuffer: processed now, not at the
				// server's next retransmission.
				return Event{Lines: r.drainMsgBuffer()}
			}
		}
		return Event{}

	case "rel_promote":
		fromUserID, _ := raw["from_user_id"].(string)
		payload, _ := raw["payload"].(string)
		if fromUserID != "" && payload != "" {
			r.ApplyRelPromote(fromUserID, payload)
		}
		return Event{}

	case "rel_promote_ack":
		fromUserID, _ := raw["from_user_id"].(string)
		if fromUserID != "" {
			r.ApplyRelPromoteAck(fromUserID)
		}
		return Event{}

	case "ping_probe":
		// A ping from any peer: answer at once with a pong (same seq/sent_at),
		// whether or not a /grp-ping of ours is running: a peer may ping us at any
		// time.
		fromUID, _ := raw["from_user_id"].(string)
		seqF, _ := raw["seq"].(float64)
		sentAtF, _ := raw["sent_at"].(float64)
		if fromUID != "" {
			seq, sentAt := uint64(seqF), int64(sentAtF)
			go func() { _ = r.Cli.SendPongProbe(r.Ctx, fromUID, seq, sentAt) }()
		}
		return Event{}

	case "pong_probe":
		seqF, _ := raw["seq"].(float64)
		sentAtF, _ := raw["sent_at"].(float64)
		r.applyPong(uint64(seqF), int64(sentAtF))
		return Event{}

	case "file_announce":
		// Cryptographic check BEFORE any real data: hash and signature only, no
		// meta_blob, name or size. Verified at once: immediate ack. Failed:
		// held instead of discarding, checked again when the sender's device
		// becomes known (RoomState.retryPendingFileAnnounces).
		r.handleFileAnnounce(raw)
		return Event{}

	case "file_offer":
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		metaBlobB64, _ := raw["meta_blob"].(string)
		if fromUserID != "" && transferID != "" {
			r.handleFileOffer(fromUserID, transferID, metaBlobB64)
		}
		return Event{}

	case "file_announce_ack":
		// Sender side: that recipient verified the announcement; only NOW do we
		// send it the real offer (meta_blob), never before.
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		if fromUserID != "" && transferID != "" {
			go r.handleFileAnnounceAck(r.Ctx, transferID, fromUserID)
		}
		return Event{}

	case "file_accept":
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		r.handleFileAccept(transferID, fromUserID)
		return Event{}

	case "file_reject":
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		r.handleFileReject(transferID, fromUserID)
		return Event{}

	case "file_offer_expired":
		// Receiver side: the sender closed an offer we had not answered (or
		// answered too late).
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		r.handleFileOfferExpired(transferID, fromUserID)
		return Event{}

	case "file_chunk":
		transferID, _ := raw["transfer_id"].(string)
		payloadB64, _ := raw["payload"].(string)
		seqF, _ := raw["seq"].(float64)
		r.handleFileChunk(transferID, payloadB64, uint64(seqF))
		return Event{}

	case "file_chunk_ack":
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		seqF, _ := raw["seq"].(float64)
		r.handleFileChunkAck(transferID, fromUserID, uint64(seqF))
		return Event{}

	case "file_verify_result":
		fromUserID, _ := raw["from_user_id"].(string)
		ok, _ := raw["ok"].(bool)
		r.handleFileVerifyResult(fromUserID, ok)
		return Event{}

	case "file_resume":
		fromUserID, _ := raw["from_user_id"].(string)
		transferID, _ := raw["transfer_id"].(string)
		fromByteF, _ := raw["from_byte"].(float64)
		r.handleFileResume(transferID, fromUserID, int64(fromByteF))
		return Event{}

	default:
		return Event{}
	}
}

// maxBufferedPerKey, as in tui.go: limits how many out-of-sequence
// messages can wait for a single keyID. It protects memory, not against a
// real loss (the sender's reliable delivery queue, pending.go).
const maxBufferedPerKey = 1000

// bufferMsg holds mm until idx becomes the next expected for keyID; a
// no-op past maxBufferedPerKey.
func bufferMsg(r *RoomState, keyID string, idx uint64, mm map[string]any) {
	if r.msgBuffer == nil {
		r.msgBuffer = make(map[string]map[uint64]map[string]any)
	}
	byIdx := r.msgBuffer[keyID]
	if byIdx == nil {
		byIdx = make(map[uint64]map[string]any)
		r.msgBuffer[keyID] = byIdx
	}
	if len(byIdx) >= maxBufferedPerKey {
		return
	}
	byIdx[idx] = mm
}

// takeBufferedMsg takes (and removes) the buffered frame for keyID/idx, if any.
func takeBufferedMsg(r *RoomState, keyID string, idx uint64) (map[string]any, bool) {
	byIdx := r.msgBuffer[keyID]
	if byIdx == nil {
		return nil, false
	}
	mm, ok := byIdx[idx]
	if ok {
		delete(byIdx, idx)
	}
	return mm, ok
}

// drainMsgBuffer processes, for every keyID now known, the buffered frame
// at its expected idx (handleIncomingMessage then cascades to the
// following ones), called right after a sender_key is registered, so
// messages that overtook their own key don't wait for the server's
// retransmission. Same as drainMsgBuffer in tui.go.
func (r *RoomState) drainMsgBuffer() []*Line {
	var lines []*Line
	keyIDs := make([]string, 0, len(r.msgBuffer))
	for keyID := range r.msgBuffer {
		keyIDs = append(keyIDs, keyID)
	}
	sort.Strings(keyIDs)
	for _, keyID := range keyIDs {
		expected, known := r.Cli.ExpectedIdx(keyID)
		if !known {
			continue
		}
		mm, ok := takeBufferedMsg(r, keyID, expected)
		if !ok {
			continue
		}
		lines = append(lines, r.handleIncomingMessage(mm)...)
	}
	return lines
}

// handleIncomingMessage routes a "message" frame through the per-keyID
// reorder buffer (RoomState.msgBuffer), as
// (*model).handleIncomingMessage in tui.go: an out-of-sequence arrival
// (idx > expected) is held without being decrypted or confirmed, never
// fast-forwarded (see the comment on Client.DecryptMsg). An arrival in the
// right order is processed (parseMessage) and unlocks in cascade every
// following one already buffered. An arrival behind the chain (idx <
// expected) gets an ack only if already shown (the original ack may be
// the one that was lost).
func (r *RoomState) handleIncomingMessage(mm map[string]any) []*Line {
	keyID, _ := mm["kid"].(string)
	idxF, _ := mm["idx"].(float64)
	idx := uint64(idxF)

	var lines []*Line

	// Self-echo: our own send never goes through the receive ratchet
	// (TakeSentText, inside parseMessage) and always arrives in send order. It
	// is recognized AND processed BEFORE the gate below, which tracks only a
	// PEER's chain ratchet (ExpectedIdx/msgBuffer, never our own senderKeyID):
	// routed there, a self-echo would be buffered forever.
	if msgID := parseMsgID(mm["msg_id"]); msgID != 0 && r.Cli.HasSentText(msgID) {
		if line := r.parseMessage(mm); line != nil {
			lines = append(lines, line)
		}
		return lines
	}

	for {
		expected, known := r.Cli.ExpectedIdx(keyID)
		if !known || idx > expected {
			bufferMsg(r, keyID, idx, mm)
			return lines
		}
		if idx < expected {
			// As in tui.go: confirmed again only if already shown; one
			// never shown is left to its sender's re-encryption.
			if fromUserID, _ := mm["from_user_id"].(string); fromUserID != "" {
				if mid := parseMsgID(mm["msg_id"]); mid != 0 && r.seenMsgIDs.Has(mid) {
					cli, ctx := r.Cli, r.Ctx
					go func() { _ = cli.SendMsgAck(ctx, fromUserID, mid) }()
				}
			}
			return lines
		}

		// idx == expected: process now, then check whether the next is buffered.
		if line := r.parseMessage(mm); line != nil {
			lines = append(lines, line)
		}

		next, ok := r.Cli.ExpectedIdx(keyID)
		if !ok {
			return lines
		}
		nextMM, buffered := takeBufferedMsg(r, keyID, next)
		if !buffered {
			return lines
		}
		mm = nextMM
		idx = next
	}
}

// parseMessage mirrors (*model).parseMessage in tui.go: the cached
// self-echo (TakeSentText) takes priority over the generic decryption
// ratchet, required with ratchetDH on (see the twin comment in tui.go).
func (r *RoomState) parseMessage(mm map[string]any) *Line {
	keyID, _ := mm["kid"].(string)
	rawText, _ := mm["text"].(string)
	idxF, _ := mm["idx"].(float64)
	idx := uint64(idxF)
	mseqF, _ := mm["mseq"].(float64) // same convention as idx: a small monotonic counter, never a full-width random value (see msg_id)
	mseq := uint64(mseqF)
	gseqF, _ := mm["gseq"].(float64) // ROOM-wide global sequence number (roomDelivery), used by explicit replies
	gseq := uint64(gseqF)
	tsRaw, _ := mm["timestamp"].(string)
	fromUserID, _ := mm["from_user_id"].(string)
	msgID := parseMsgID(mm["msg_id"])

	ts := ""
	if t, err := time.Parse(time.RFC3339Nano, tsRaw); err == nil {
		ts = t.Local().Format(shared.TimeLayout)
	}

	var from, text string
	var replyTo uint64
	var selfEcho bool
	if msgID != 0 {
		if cached, rt, ok := r.Cli.TakeSentText(msgID); ok {
			from = r.MyUsername
			text = cached
			replyTo = rt
			selfEcho = true
		}
	}
	if from == "" {
		from, text, replyTo = r.Cli.DecryptMsg(keyID, rawText, idx)
	}
	if from == "" {
		// Not decrypted (e.g. refused by DecryptMsg): no line and no ack,
		// so its sender re-encrypts it under a new generation once the
		// message TTL expires.
		return nil
	}

	// The sender is the member behind the server-authenticated
	// from_user_id, identified by its key, never the name sealed in the
	// payload, which is self-declared and only a fallback label for a
	// session not yet registered.
	fromKey := r.Cli.LookupMemberKey(fromUserID)
	if selfEcho {
		fromKey = r.MyKey
	}
	isOwn := selfEcho || (fromKey != "" && fromKey == r.MyKey)
	if fromKey != "" {
		from = r.MemberName(fromKey)
	}

	// A message its sender re-encrypted past the TTL (same msgID) that
	// was already shown: confirmed again, never shown twice.
	if msgID != 0 {
		if r.seenMsgIDs.Seen(msgID) {
			r.deliveryAcks(msgID, gseq, fromUserID, selfEcho, isOwn)
			return nil
		}
	}

	// System announcement "new member added to the group" (/grp-add-member),
	// not a chat message: handled and validated separately, never shown as
	// plain text (see applyGroupMemberAdded).
	if strings.HasPrefix(text, groupMemberAddedPrefix) {
		r.deliveryAcks(msgID, gseq, fromUserID, selfEcho, isOwn)
		return r.applyGroupMemberAdded(fromUserID, ts, strings.TrimPrefix(text, groupMemberAddedPrefix))
	}

	// The sender device's hybrid signature, checked against the device the
	// host showed for that member, as the matching block of parseMessage in
	// tui.go: a sibling device's message is checked as well, only our own
	// self-echo needs no check.
	status := SigOwn
	var deviceTag string
	var deviceTagNew bool
	if !selfEcho {
		sig, _ := mm["sig"].(string)
		switch r.Cli.VerifyMsg(fromUserID, keyID, idx, mseq, msgID, rawText, sig) {
		case client.SigValid:
			status = SigValid
			if dev, ok := r.Cli.MemberDevice(fromUserID); ok {
				deviceTag = DeviceTagOf(dev)
				if !isOwn && r.OnContactDevicePub != nil {
					deviceTagNew = r.OnContactDevicePub(fromKey, dev.Sign.Ed)
				}
			}
		case client.SigInvalid:
			status = SigInvalid
		default:
			status = SigPending
		}
	}

	line := &Line{
		Username:     from,
		FromKey:      fromKey,
		Text:         text,
		RawText:      rawText,
		Timestamp:    ts,
		Own:          isOwn,
		SigStatus:    status,
		DeviceTag:    deviceTag,
		DeviceTagNew: deviceTagNew,
		MsgSeq:       mseq,
		GSeq:         gseq,
		ReplyTo:      replyTo,
	}
	if isOwn && msgID != 0 {
		line.MsgID = msgID // ACKs are tracked only on our own messages
		r.registerSentLine(line)
	}

	r.deliveryAcks(msgID, gseq, fromUserID, selfEcho, isOwn)
	return line
}

// deliveryAcks confirms a processed broadcast message: a msg_ack to its
// sender for someone else's message. For our own self-echo (a cache hit
// on TakeSentText, never just the username-match "isOwn": a sibling
// device with the same username decrypted via DecryptMsg would have
// isOwn=true without being our own send) it is the server's pickup
// (roomDelivery.Dispatch), never a separate frame: frees client-side
// backpressure right away, then confirms to the server (self_relay_ack)
// that it can remove the entry from its own queue.
func (r *RoomState) deliveryAcks(msgID, gseq uint64, fromUserID string, selfEcho, isOwn bool) {
	if !isOwn && fromUserID != "" && msgID != 0 {
		cli, ctx := r.Cli, r.Ctx
		go func() { _ = cli.SendMsgAck(ctx, fromUserID, msgID) }()
	}
	if selfEcho && msgID != 0 && gseq != 0 {
		r.Cli.HandleServerAck(msgID, gseq)
		cli, ctx := r.Cli, r.Ctx
		go func() { _ = cli.SendSelfRelayAck(ctx, msgID) }()
		// The self-echo freed a backpressure slot: messages waiting in
		// the outbox can leave.
		if r.OutboxLen() > 0 {
			go r.FlushOutbox()
		}
	}
}

// applyGroupMemberAdded validates and applies a "\x00GM\x00" announcement
// (see groupMemberAddedPrefix), as (*model).applyGroupMemberAdded in
// tui.go: accepted only if the sender authenticated at the WS session
// level (Cli.LookupMemberKey(fromUserID), not the self-declared "from" in
// the encrypted payload) is HostKey; any other sender is dropped silently,
// because only the host may change the trusted membership. Idempotent
// through AddMember (deduplicated by identity key): if the member is
// already known (redelivery, reconnection) there is nothing to show.
func (r *RoomState) applyGroupMemberAdded(fromUserID, ts, payloadJSON string) *Line {
	if r.HostKey == "" || r.Cli.LookupMemberKey(fromUserID) != r.HostKey {
		client.Dbg("grp-add-member: announcement dropped, sender %s is not the host", client.ShortUID(fromUserID))
		return nil
	}
	var payload groupMemberAddedPayload
	if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil || len(payload.Member.IdentityPub) != ed25519.PublicKeySize {
		return nil
	}
	if !r.AddMember(payload.Member) {
		return nil // already present
	}
	key := MemberKey(payload.Member)
	r.SetMemberLabel(key, payload.Member.Username)
	return &Line{System: true, Timestamp: ts, Text: i18n.T("android.member_added_notice", r.MemberName(key))}
}

// AnnounceMemberAdded sends the members already connected the system
// broadcast announcing a new member just added (screens.addMember,
// /grp-add-member), on the same SenderKey channel as normal messages
// (Client.Send), NEVER the file/contact card pipeline. Called after the
// knock to the new member was sent; best-effort, a failure does not undo
// the addition (the new member gets the updated membership in its own
// "init").
func (r *RoomState) AnnounceMemberAdded(ctx context.Context, mi shared.MemberInfo) error {
	raw, err := json.Marshal(groupMemberAddedPayload{Member: mi})
	if err != nil {
		return err
	}
	_, err = r.Cli.Send(ctx, groupMemberAddedPrefix+string(raw))
	return err
}

// applyPong records the RTT of an expected pong and prepares the
// incremental text for OnPingUpdate, as the "pong_probe" case in tui.go. A
// stale pong (session closed or never started) or not ours (unknown seq,
// e.g. from an earlier /grp-ping) is ignored silently, as on desktop. At
// the last expected pong it clears the session state and also appends the
// min/avg/max statistics line.
func (r *RoomState) applyPong(seq uint64, sentAt int64) {
	r.pingMu.Lock()
	if !r.pingPending[seq] {
		r.pingMu.Unlock()
		return
	}
	delete(r.pingPending, seq)
	rttMs := float64(time.Now().UnixNano()-sentAt) / 1e6
	r.pingRTTs = append(r.pingRTTs, rttMs)
	n := len(r.pingRTTs)
	total := r.pingTotal
	text := fmt.Sprintf(i18n.T("android.ping_probe_line"), n, total, rttMs)
	if n == total {
		minR, maxR, sum := r.pingRTTs[0], r.pingRTTs[0], 0.0
		for _, x := range r.pingRTTs {
			sum += x
			if x < minR {
				minR = x
			}
			if x > maxR {
				maxR = x
			}
		}
		avg := sum / float64(n)
		text += "\n" + fmt.Sprintf(i18n.T("android.ping_stats"), minR, avg, maxR, n, total)
		r.pingRTTs = r.pingRTTs[:0]
		r.pingTotal = 0
	}
	cb := r.OnPingUpdate
	r.pingMu.Unlock()
	if cb != nil {
		cb(text)
	}
}

// parseMsgID reads msg_id from the frame decoded into map[string]any: on
// the wire it is a decimal string, not a JSON number (encoding/json decodes
// numbers as float64, exact only up to 2^53, and a full-width random
// uint64 would almost always get corrupted).
func parseMsgID(v any) uint64 {
	s, _ := v.(string)
	id, _ := strconv.ParseUint(s, 10, 64)
	return id
}

// registerMember registers the session described by an init/user_joined
// entry (user_id, username, identity_pub, session_pub, mlkem_pub) and
// returns its member key: "" if the entry carries no identity key.
func (r *RoomState) registerMember(um map[string]any) shared.HexKey {
	uid, _ := um["user_id"].(string)
	name, _ := um["username"].(string)
	identityPub := decodeIdentityPubField(um)
	key := client.MemberKeyOf(identityPub)
	if uid == "" || key == "" {
		return ""
	}
	r.Cli.RegisterUser(uid, name, identityPub)
	if sessionPub, _ := um["session_pub"].(string); sessionPub != "" {
		r.Cli.RegisterSessionPub(uid, sessionPub)
	}
	if mlkemPub := decodeMLKEMPubField(um); mlkemPub != nil {
		r.Cli.RegisterMLKEMPub(uid, mlkemPub)
	}
	if member, _ := um["member"].(string); member != "" {
		r.Cli.RegisterMember(uid, member)
	}
	r.SetMemberLabel(key, name)
	return key
}

// decodeIdentityPubField reads the "identity_pub" field of an
// init/user_joined entry.
func decodeIdentityPubField(raw map[string]any) []byte {
	s, _ := raw["identity_pub"].(string)
	if s == "" {
		return nil
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return dec
}
