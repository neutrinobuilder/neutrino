// Package chat holds the "headless" state of a room (no bubbletea rendering),
// the minimal equivalent of roomTab in internal/client/tui/tui.go: the
// connection, the raw frames received, their decryption and the state the
// screens render.
package chat

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// RoomState keeps a room connection alive. The connection and its read
// loop (RunWithReconnect) live for the whole of Ctx, whatever screen is
// open at the moment: the room's shell button only SHOWS this existing
// state (SnapshotLines + OnEvent), it neither creates nor destroys it.
type RoomState struct {
	Cli        *client.Client
	Ctx        context.Context
	Cancel     context.CancelFunc
	GroupID    string
	MyUsername string
	// MyKey is our own member key (client.MemberKeyOf of our root
	// identity key): room members are identified by key, never by
	// username, which is only a display label.
	MyKey shared.HexKey

	// MyDevicePub is our own device public key (st.KS.DevicePubKey(), the one
	// passed to client.New in screens.ConnectRoom), used in Dispatch to set dp
	// on the self-echo of our messages so the DEV tag shows on our own
	// messages too, as model.myDevicePub in tui.go.
	MyDevicePub []byte

	// usersMu protects users: written only by Dispatch (network goroutine,
	// sequential within itself) but read from several goroutines,
	// runRoomWatchdog (screens/roomconnect.go, an independent ticker) and
	// screens built on Fyne's UI thread while the network goroutine may change
	// the list. Never a direct field access outside this file: UsersSnapshot()
	// for readers, users directly only inside Dispatch (which holds the lock
	// at every write).
	usersMu sync.Mutex
	// online holds the member keys of the members currently connected.
	online []shared.HexKey
	// memberJoined, true once a member other than ourselves has been
	// connected (addOnline): the room is no longer waiting for its first
	// member even after that member leaves.
	memberJoined bool
	// labels maps a member key to the username it is known under in this
	// room: display only, never used to identify anyone.
	labels map[shared.HexKey]string

	// HostKey is the member key of whoever hosts this room, set once at
	// connection (screens.ConnectRoom) and never changed afterwards, so
	// readable without a mutex. A "new member added" announcement
	// (dispatch.go: groupMemberAddedPrefix) is accepted only from the
	// session authenticated as this key.
	HostKey shared.HexKey

	// dangerMu protects dangerSent and dangerReported (danger.go).
	dangerMu       sync.Mutex
	dangerSent     map[shared.HexKey]bool
	dangerReported map[shared.HexKey]bool
	// onDangerNotice, set by the screen (SetOnDangerNotice), runs when
	// another member reports member pub in danger (host: it hosts the
	// room); it returns whether the report applies here, false for this
	// identity or one of its contacts, which see the danger by
	// themselves.
	onDangerNotice func(pub []byte, host bool) bool

	// linesMu protects Lines and onEvent: RunWithReconnect writes from a
	// network goroutine independent of the UI; SnapshotLines/OnEvent are read
	// and set from Fyne's main goroutine whenever a screen shows (or stops
	// showing) this room.
	linesMu sync.Mutex
	lines   []*Line
	onEvent func(Event)

	// pendingAckLines maps msgID to a line already in lines, for our OWN
	// messages only (Line.MsgID != 0, set in parseMessage), as
	// model.pendingAckLines in tui.go: an incoming "msg_ack" updates the
	// matching line's AckedBy, shown as "○" (no ack) or a green "✓N" in the UI
	// (room_tab.go). Protected by the same linesMu: the line lives in lines,
	// and changing one of its fields needs the same mutual exclusion.
	pendingAckLines map[uint64]*Line

	// msgBuffer: receive reordering, as roomTab.msgBuffer in tui.go. The
	// ciphertext (whole raw frame, not only the text) is held by keyID/idx
	// until its turn comes, never a ratchet fast-forward (see
	// Client.DecryptMsg). Written and read only by the network goroutine
	// (Dispatch, sequential, the same goroutine for the whole life of
	// RunWithReconnect): no dedicated mutex needed.
	msgBuffer map[string]map[uint64]map[string]any

	// seenMsgIDs: msgIDs already shown, see parseMessage. Same goroutine
	// as msgBuffer, no dedicated mutex.
	seenMsgIDs client.SeenIDs

	// membersMu protects Members: written once at connection
	// (screens.ConnectRoom, before any goroutine starts, so that write needs
	// no lock) but it may grow at runtime after a /grp-add-member, both for
	// the host running it (Fyne UI goroutine) and, for every OTHER member
	// already connected, when the matching broadcast arrives on the network
	// goroutine (dispatch.go: groupMemberAddedPrefix). Two goroutines may
	// touch the same slice, so always through MembersSnapshot/AddMember, never
	// a direct field access.
	membersMu sync.Mutex
	// Members: the room's known membership (who created or accepted it, plus
	// who was added later). Also used by "save as group": a saved group
	// records the CURRENT membership, not only the original invite's.
	Members []shared.MemberInfo

	// promotionsMu protects promotions, the promotions to contact in
	// progress with members that are not contacts (as tab.promotions in
	// tui.go), written by the network goroutine (Dispatch, "rel_promote")
	// and by the UI (SendRelPromote).
	promotionsMu sync.Mutex
	promotions   map[shared.HexKey]*Promotion

	// senderKeySentMu protects senderKeySent: per username, true if
	// SendSenderKeyReliable has succeeded AT LEAST ONCE toward this peer for
	// the current sender_key, as roomTab.senderKeySent in tui.go. Cleared
	// (ResetSenderKeySent) at each successful RotateSenderKey.
	senderKeySentMu sync.Mutex
	senderKeySent   map[shared.HexKey]bool

	// Every member-related hook below takes a member key (see MyKey),
	// never a username.

	// OnFinalizePromotion, if not nil, is called when BOTH sides have run
	// the promotion (MyPromoteSent and PeerPromoted): it saves the member as
	// a contact from the card it offered, as finalizePromotion in tui.go.
	// Set by screens.BuildRoomTab.
	OnFinalizePromotion func(memberKey shared.HexKey, card string) error

	// OnContactDevicePub, if not nil, is called (from a network goroutine,
	// never the Fyne UI thread) when an incoming message verifies a valid
	// device_sig (dispatch.go: parseMessage), as model.onContactDevicePub in
	// tui.go. The caller (screens.BuildRoomTab) compares devicePub with
	// Contact.KnownDevicePub, stores it in st.KS if different, and returns
	// true ONLY if a known device was replaced by a different one (never on
	// the first TOFU adoption); used to color the "[DEV:xx]" tag differently.
	OnContactDevicePub func(memberKey shared.HexKey, devicePub []byte) (isNew bool)

	// memberStatesMu protects memberStates, as roomTab.memberStates in
	// tui.go: to show an offline member with a gray name ("left on purpose")
	// rather than red ("crash/disconnection") in the member grid, the two
	// cases must be told apart; the "reason" field of the "user_left" frame
	// ("left" vs any other value) is the only source, read in dispatch.go.
	// Missing = never set = treated as a crash (same default as memberCrashed
	// on desktop).
	memberStatesMu sync.Mutex
	memberStates   map[shared.HexKey]string

	// noJoinMu/noJoinPrompted: guard against a double "nobody accepted the
	// invite yet" popup (see TryMarkNoJoinPrompted/ResetNoJoinPrompted).
	noJoinMu       sync.Mutex
	noJoinPrompted bool

	// wakeMu/lastWakeActedAt: cooldown against a repeated forced reconnect
	// (see TriggerReconnect), as roomTab.lastWakeActedAt in tui.go: several
	// members may detect the same outage and send a wake in parallel, or a
	// buggy or malicious sender may flood several.
	wakeMu          sync.Mutex
	lastWakeActedAt time.Time

	// lastActivityAt: time of the last frame received on this room (unix
	// nano, atomic: written by Listen on the network goroutine, read by
	// runRoomWatchdog on its own periodic goroutine), as
	// roomTab.lastActivityAt in tui.go. A recent application round trip (any
	// frame: message, ack, user_joined) is stronger liveness proof than
	// ping/pong, because it also exercises both sides' application dispatch
	// loops, not only the WS-level auto-pong; see
	// LastActivity/runRoomWatchdog.
	lastActivityAt atomic.Int64

	// rekeyOnNextInit, as roomTab.rekeyOnNextInit in tui.go (cmdReconnect):
	// /grp-reconnect must rotate the senderKey (new key, new ratchet) ONLY
	// after the reconnection is confirmed by the next "init" frame, never at
	// once, because RotateSenderKey (internal/client) distributes the new key
	// to the peers known at THAT moment (c.peerSessionPubs), filled by that
	// very "init" frame. atomic.Bool because it is written by ForceReconnect
	// (Fyne UI goroutine) and read/cleared by Dispatch (network goroutine,
	// "init" case); kept off the other guards' mutex so independent concepts
	// do not share a lock.
	rekeyOnNextInit atomic.Bool

	// OnNoJoinPrompt is called (never on a UI goroutine, the caller must wrap
	// it in fyne.Do) when the host of this room must be asked: no invitee has
	// joined yet and either all declined or the timeout expired; see
	// security.applyInviteDeclined and screens.ConnectRoom. nil for the tabs
	// of invited members (not host).
	OnNoJoinPrompt func()

	// transfersMu protects outgoingTransfers/outgoingTransfersSending/
	// incomingTransfers: written both by the network goroutine (Dispatch,
	// handleFileAccept/handleFileReject/handleFileChunk) and by goroutines
	// started from the UI on the "Send" tap (screens/filetransfer.go,
	// contactcard.go, room.SendFile) or "Reject" (screens/filetransfer.go,
	// room.RejectIncomingOffer). "fatal error: concurrent map write" is an
	// unrecoverable crash, not a plain panic. Always through the methods
	// below, never a direct field access outside this file,
	// filesend.go and filerecv.go (same package, same methods).
	transfersMu sync.Mutex
	// File transfer fields, see filetransfer.go.
	outgoingTransfers        map[string]*OutgoingTransfer // waiting for an answer from every recipient
	outgoingTransfersSending map[string]*OutgoingTransfer // chunk send in progress (see the twin field in tui.go)
	incomingTransfers        map[string]*IncomingTransfer
	Progress                 *ProgressRegistry

	// fileAnnounceMu protects verifiedFileHashes/pendingFileAnnounces,
	// written by the network goroutine (dispatch.go) and read by the UI
	// (accepting an offer).
	fileAnnounceMu sync.Mutex
	// verifiedFileHashes: ciphertext hash already verified at the
	// announcement, waiting for the real file_offer (the "file_offer" case
	// takes it to set IncomingTransfer.Hash); used at the end of the transfer
	// for an integrity comparison, no signature check again. Key transferID,
	// small value (32 bytes).
	verifiedFileHashes map[string][]byte
	// pendingFileAnnounces: a file_announce from a member whose device is not
	// known yet stays here until its credentials arrive (see
	// retryPendingFileAnnounces). It expires at its deadline (the same
	// FileTransferOfferTimeout the sender uses).
	pendingFileAnnounces map[string]*PendingFileAnnounce

	// OnFileOfferReady is called (never on a UI goroutine, the caller must
	// wrap it in fyne.Do) when an incoming offer's metadata are decrypted and
	// the UI must show the accept/reject popup.
	OnFileOfferReady func(*IncomingTransfer)
	// OnFileProgress is called at each progress of a known transfer (send or
	// receive); the caller reads the state from Progress.Snapshot().
	OnFileProgress func()
	// OnFileError is called when a transfer fails with a recognizable cause
	// (reading the temporary file, invalid signature, failed decryption, see
	// filerecv.go: finalizeIncomingTransfer), never on a UI goroutine (the
	// caller must wrap it in fyne.Do), so the Console shows the reason, as the
	// desktop TUI does for each of the three cases.
	OnFileError func(msg string)
	// OnFileInfo is called for the informational (non-error) events of a
	// send's life cycle: offer sent, each acceptance or rejection received,
	// final completion, as the life cycle the desktop TUI writes to the
	// Console (send_file_offer_sent_console/send_file_accepted_by/
	// send_file_rejected_by/send_file_complete). Never on a UI goroutine, the
	// caller must wrap it in fyne.Do.
	OnFileInfo func(msg string)
	// OnFileOfferExpired is called when the sender closed an incoming offer
	// not answered in time, or answered too late. Never on a UI goroutine,
	// the caller must wrap it in fyne.Do.
	OnFileOfferExpired func(it *IncomingTransfer)
	// OnFileReadyToSave is called when a received file has been decrypted and
	// verified, ready to be written to disk.
	OnFileReadyToSave func(fileName, from string, data []byte)
	// OnHostRevoked is called, once, when the device hosting a room this
	// device is a member of is no longer valid for its identity. Never on
	// a UI goroutine.
	OnHostRevoked func()
	// OnPendingEscalation is called, once per stretch, when our oldest
	// unconfirmed message gets older than pending_escalation_age, as the
	// Console warning of cmdRetryPending in tui.go. Never on a UI
	// goroutine, the caller must wrap it in fyne.Do.
	OnPendingEscalation func()
	// OnContactCardReady is called instead of OnFileReadyToSave when the
	// transfer just completed is a contact card (/grp-contact-send, detected
	// by the ContactCardPrefix prefix, see filerecv.go:
	// finalizeIncomingTransfer). Never on a UI goroutine, the caller must wrap
	// it in fyne.Do.
	OnContactCardReady func(fromKey shared.HexKey, card *ContactCard)

	// Ping (/grp-ping), as model.pingPending/pingRTTs/pingTotal in tui.go: the
	// state of ONE probe session at a time for THIS room, cleared at each new
	// successful StartPing. Its own mutex: pongs arrive from the network
	// goroutine (Dispatch) and are read and updated together in applyPong.
	pingMu      sync.Mutex
	pingPending map[uint64]bool
	pingRTTs    []float64
	pingTotal   int

	// OnPingUpdate is called (never on a UI goroutine, the caller must wrap it
	// in fyne.Do) each time an expected pong arrives, with the incremental
	// text to append to the popup; nil if no /grp-ping popup is open. An
	// incoming ping_probe is answered automatically regardless of this field
	// (see dispatch.go: "ping_probe" case); only the side that ASKED for the
	// ping reads the pongs through this callback.
	OnPingUpdate func(text string)

	// OnChatMessage is called (never on a UI goroutine, the caller must wrap it
	// in fyne.Do if it touches widgets) at each "type":"message" frame received
	// by RunWithReconnect, WHATEVER screen is shown (unlike
	// onEvent/SetOnEvent above, active only while this room's screen is
	// displayed), the same "typ == message" condition as tui.go
	// (roomServerMsg): it filters on the frame TYPE, not the content (a
	// Line.System inside a "message" frame, e.g. the \x00GM\x00 announcement,
	// still lights the indicator, as on desktop). screens.ConnectRoom uses it
	// to light the "unread" indicator of the room's shell button when
	// st.ActiveTab() is not this room.
	OnChatMessage func()

	// OnNotMember is called, once, when the host removed this identity
	// from the room or the room no longer exists on it
	// (client.ErrNotRoomMember): no reconnection follows.
	OnNotMember func()

	// OnSendError reports a failure of a message leaving the outbox
	// (FlushOutbox), backpressure excluded; screens.ConnectRoom sends it
	// to the Console.
	OnSendError func(error)

	outbox roomOutbox
}

// Listen reads frames from the client until the context is cancelled or
// the connection drops, calling onFrame for each raw frame and onErr on
// disconnection. A plain blocking loop (run in its own goroutine), where
// tui.go uses waitForRoom with a tea.Cmd rescheduled at each frame.
func (r *RoomState) Listen(onFrame func(raw map[string]any), onErr func(error)) {
	for {
		raw, err := r.Cli.ReadMsg(r.Ctx)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return
		}
		r.lastActivityAt.Store(time.Now().UnixNano())
		if onFrame != nil {
			onFrame(raw)
		}
	}
}

// LastActivity returns the time of the last frame received on this room;
// the zero value if nothing has arrived yet (time.Since then reads it as
// "long ago", triggering a ping at the watchdog's first round, as
// intended). See lastActivityAt.
func (r *RoomState) LastActivity() time.Time {
	ns := r.lastActivityAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// AppendLine stores a line (system or message) in the room's history and, if
// a screen is showing it right now (OnEvent set), notifies it. Storage always
// happens, even with no screen open on this room, as on desktop, where a room
// tab keeps receiving lines while the user looks at another. The timestamp is
// set here if missing, with the same layout (shared.TimeLayout) as the rest
// of the UI.
func (r *RoomState) AppendLine(l *Line) {
	if l.Timestamp == "" {
		l.Timestamp = shared.Now()
	}
	r.linesMu.Lock()
	r.lines = append(r.lines, l)
	if n := len(r.lines) - RoomMaxLines(); n > 0 {
		// The oldest lines leave the history, and our own among them
		// leave the ack tracking.
		for _, old := range r.lines[:n] {
			if old.MsgID != 0 && r.pendingAckLines[old.MsgID] == old {
				delete(r.pendingAckLines, old.MsgID)
			}
		}
		clear(r.lines[:n])
		r.lines = r.lines[n:]
	}
	cb := r.onEvent
	r.linesMu.Unlock()
	if cb != nil {
		cb(Event{Line: l})
	}
}

// SnapshotLines returns a copy of the line history so far, used by a
// screen when it opens to fill the view without losing anything that
// happened while it was not visible.
func (r *RoomState) SnapshotLines() []*Line {
	r.linesMu.Lock()
	defer r.linesMu.Unlock()
	out := make([]*Line, len(r.lines))
	copy(out, r.lines)
	return out
}

// SetOnEvent registers the callback called at each new Event (line and/or
// member change), NEVER on a UI goroutine: the caller must wrap it in
// fyne.Do. nil turns it off when the screen showing it closes (connection
// and log go on; nobody is notified live until a screen turns it on again
// with SnapshotLines).
func (r *RoomState) SetOnEvent(cb func(Event)) {
	r.linesMu.Lock()
	r.onEvent = cb
	r.linesMu.Unlock()
}

func (r *RoomState) notify(ev Event) {
	r.linesMu.Lock()
	cb := r.onEvent
	r.linesMu.Unlock()
	if cb != nil {
		cb(ev)
	}
}

// MembersSnapshot returns a copy of the room's known membership, the only
// safe way to read Members after the connection, see the field comment.
func (r *RoomState) MembersSnapshot() []shared.MemberInfo {
	r.membersMu.Lock()
	defer r.membersMu.Unlock()
	out := make([]shared.MemberInfo, len(r.Members))
	copy(out, r.Members)
	return out
}

// AddMember adds a member to Members if not already present, as the local
// update of tab.groupMembers in cmdAddMember/applyGroupMemberAdded in
// tui.go. Idempotent: returns false if the member was already there
// (redelivery, reconnection), true if it was added.
// Members are deduplicated by identity key, never by username: two
// members with the same name are two distinct members.
func (r *RoomState) AddMember(mi shared.MemberInfo) bool {
	key := MemberKey(mi)
	if key == "" {
		return false
	}
	r.membersMu.Lock()
	defer r.membersMu.Unlock()
	for _, mb := range r.Members {
		if MemberKey(mb) == key {
			return false
		}
	}
	r.Members = append(r.Members, mi)
	return true
}

// MemberKey is the member key of a room member.
func MemberKey(mi shared.MemberInfo) shared.HexKey {
	return client.MemberKeyOf(mi.IdentityPub)
}

// MemberPub decodes a member key back into the identity key, nil if
// malformed.
func MemberPub(key shared.HexKey) ed25519.PublicKey {
	b := key.Bytes()
	if len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// KeyFingerprint is a short hex fingerprint of a member key, for display.
func KeyFingerprint(key shared.HexKey) string {
	pub := MemberPub(key)
	if pub == nil {
		return "?"
	}
	return hex.EncodeToString(pub[:4])
}

// SetMemberLabel records the username a member is known under in this
// room: display only.
func (r *RoomState) SetMemberLabel(key shared.HexKey, name string) {
	if key == "" || name == "" {
		return
	}
	r.usersMu.Lock()
	if r.labels == nil {
		r.labels = make(map[shared.HexKey]string)
	}
	r.labels[key] = name
	r.usersMu.Unlock()
}

// MemberLabel is the username a member is known under in this room: the
// label of its session, else the name it was invited under, else its key
// fingerprint.
func (r *RoomState) MemberLabel(key shared.HexKey) string {
	if key == r.MyKey {
		return r.MyUsername
	}
	r.usersMu.Lock()
	label := r.labels[key]
	r.usersMu.Unlock()
	if label != "" {
		return label
	}
	for _, mb := range r.MembersSnapshot() {
		if MemberKey(mb) == key && mb.Username != "" {
			return mb.Username
		}
	}
	return KeyFingerprint(key)
}

// MemberName is MemberLabel with a short key fingerprint appended when
// another member of this room shows the same label, or the same label
// as ours, so homonyms stay distinguishable. Display only: never used
// to identify anyone.
func (r *RoomState) MemberName(key shared.HexKey) string {
	if key == "" {
		return ""
	}
	name := r.MemberLabel(key)
	if key == r.MyKey {
		return name
	}
	if name == r.MyUsername {
		return name + " ·" + KeyFingerprint(key)
	}
	for _, other := range r.knownMemberKeys() {
		if other != key && other != r.MyKey && r.MemberLabel(other) == name {
			return name + " ·" + KeyFingerprint(key)
		}
	}
	return name
}

// knownMemberKeys lists every member key this room knows of: its
// composition plus every session label seen.
func (r *RoomState) knownMemberKeys() []shared.HexKey {
	seen := make(map[shared.HexKey]bool)
	var out []shared.HexKey
	for _, mb := range r.MembersSnapshot() {
		if k := MemberKey(mb); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	r.usersMu.Lock()
	for k := range r.labels {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	r.usersMu.Unlock()
	return out
}

// addOnline marks the member with the given key as connected, once.
func (r *RoomState) addOnline(key shared.HexKey) {
	if key == "" {
		return
	}
	r.usersMu.Lock()
	if !slices.Contains(r.online, key) {
		r.online = append(r.online, key)
	}
	if key != r.MyKey {
		r.memberJoined = true
	}
	r.usersMu.Unlock()
}

// removeOnline marks the member with the given key as disconnected.
func (r *RoomState) removeOnline(key shared.HexKey) {
	r.usersMu.Lock()
	r.online = slices.DeleteFunc(r.online, func(k shared.HexKey) bool { return k == key })
	r.usersMu.Unlock()
}

// IsOnline reports whether the member with the given key is connected.
func (r *RoomState) IsOnline(key shared.HexKey) bool {
	r.usersMu.Lock()
	defer r.usersMu.Unlock()
	return slices.Contains(r.online, key)
}

// SetMemberState records why a member is offline ("left" = left on purpose
// with /grp-exit or equivalent, "declined" = declined the invite before
// ever joining (see security.applyInviteDeclined), "banned" = removed with
// /grp-ban (host only, see groupmembers.go), any other value = unannounced
// disconnection). Called by dispatch.go on the "user_left" frame and by
// BuildBanMember, as tab.memberStates in tui.go. Keyed by member key.
func (r *RoomState) SetMemberState(key shared.HexKey, reason string) {
	r.memberStatesMu.Lock()
	if r.memberStates == nil {
		r.memberStates = make(map[shared.HexKey]string)
	}
	r.memberStates[key] = reason
	r.memberStatesMu.Unlock()
}

// MemberLeft reports whether the member with this key is shown with a gray
// name: left on purpose ("left"), declined the invite before ever joining
// ("declined"), or removed by the host ("banned"), the same visual
// distinction as memberLeft/memberDeclined/memberBanned on desktop (all
// three alike: gray name, red dot). false (so "crash", red name) also for a
// member never seen disconnecting, the same default as memberCrashed on
// desktop.
func (r *RoomState) MemberLeft(key shared.HexKey) bool {
	r.memberStatesMu.Lock()
	defer r.memberStatesMu.Unlock()
	switch r.memberStates[key] {
	case "left", "declined", "banned":
		return true
	default:
		return false
	}
}

// InvitedKeys returns the keys of those invited to this room, ourselves
// excluded, as roomTab.invitedKeys in tui.go. Used only on the host side,
// for "nobody accepted the invite yet, close the room?" (see
// screens.ConnectRoom/security.applyInviteDeclined).
func (r *RoomState) InvitedKeys() []shared.HexKey {
	r.membersMu.Lock()
	defer r.membersMu.Unlock()
	out := make([]shared.HexKey, 0, len(r.Members))
	for _, mb := range r.Members {
		if k := MemberKey(mb); k != "" && k != r.MyKey {
			out = append(out, k)
		}
	}
	return out
}

// OnlineSnapshot returns a copy of the keys of the members connected now,
// the only safe way to read online outside Dispatch (which changes it on
// its network goroutine, under usersMu).
func (r *RoomState) OnlineSnapshot() []shared.HexKey {
	r.usersMu.Lock()
	defer r.usersMu.Unlock()
	out := make([]shared.HexKey, len(r.online))
	copy(out, r.online)
	return out
}

// AnyoneJoined reports whether at least one member other than ourselves
// has been connected, even if they have left since.
func (r *RoomState) AnyoneJoined() bool {
	r.usersMu.Lock()
	defer r.usersMu.Unlock()
	return r.memberJoined
}

// Promotion is a promotion to contact in progress with a room member that
// is not a contact, as promotion in tui.go.
type Promotion struct {
	// PeerCard is the member's identity card, received with its rel_promote
	// (signed by its device, see client.Client.OpenRelPromote): PeerPromoted
	// says it arrived.
	PeerCard     string
	PeerPromoted bool
	// MyPromoteSent: true after the user ran the promotion on this member.
	// An explicit human action is needed on BOTH sides, never automatic on
	// the mere arrival of THEIR rel_promote.
	MyPromoteSent bool
	// PeerPromoteAcked: true if the peer confirmed (rel_promote_ack) it
	// received OUR rel_promote (no automatic retry, log visibility only).
	PeerPromoteAcked bool
}

// promotionFor returns (creating it if missing) the promotion with key;
// always called under promotionsMu.
func (r *RoomState) promotionFor(key shared.HexKey) *Promotion {
	if r.promotions == nil {
		r.promotions = make(map[shared.HexKey]*Promotion)
	}
	p := r.promotions[key]
	if p == nil {
		p = &Promotion{}
		r.promotions[key] = p
	}
	return p
}

// ApplyRelPromote opens and checks an incoming rel_promote: the member
// offers its identity card to become a contact (client.OpenRelPromote:
// signed by its device, of its own identity). If WE have already sent ours
// too (MyPromoteSent), the contact is saved at once, as applyRelPromote in
// tui.go.
func (r *RoomState) ApplyRelPromote(fromUserID, payloadB64 string) {
	key := r.Cli.LookupMemberKey(fromUserID)
	if key == "" {
		return
	}
	_, card, ok := r.Cli.OpenRelPromote(fromUserID, payloadB64)
	if !ok {
		client.Dbg("rel_promote: from %s not valid, dropped", r.MemberName(key))
		return
	}
	r.promotionsMu.Lock()
	rel := r.promotionFor(key)
	rel.PeerCard = card
	rel.PeerPromoted = true
	finalize := rel.MyPromoteSent
	if finalize {
		delete(r.promotions, key)
	}
	r.promotionsMu.Unlock()
	client.Dbg("rel_promote: received and applied from %s, sending ack", r.MemberName(key))
	go func() {
		if err := r.Cli.SendRelPromoteAck(r.Ctx, fromUserID); err != nil {
			client.Dbg("rel_promote_ack: send to %s FAILED: %v", r.MemberName(key), err)
		}
	}()
	if finalize && r.OnFinalizePromotion != nil {
		_ = r.OnFinalizePromotion(key, card)
	}
}

// ApplyRelPromoteAck records the confirmation that OUR rel_promote arrived
// and was applied by the peer. No automatic retry depends on it (see
// PeerPromoteAcked), only log visibility.
func (r *RoomState) ApplyRelPromoteAck(fromUserID string) {
	key := r.Cli.LookupMemberKey(fromUserID)
	if key == "" {
		return
	}
	r.promotionsMu.Lock()
	defer r.promotionsMu.Unlock()
	if rel := r.promotions[key]; rel != nil {
		rel.PeerPromoteAcked = true
		client.Dbg("rel_promote_ack: confirmed by %s", r.MemberName(key))
	}
}

// SendRelPromote offers our identity card myCard to the member with key
// (explicit human action, the /grp-promote equivalent); if the peer has
// already offered its own (PeerPromoted), the contact is saved at once.
// Returns false if the member's device is not recognized yet.
func (r *RoomState) SendRelPromote(ctx context.Context, toUserID string, key shared.HexKey, myCard string) bool {
	if !r.MemberDeviceKnown(key) {
		return false
	}
	r.promotionsMu.Lock()
	rel := r.promotionFor(key)
	rel.MyPromoteSent = true
	finalize := rel.PeerPromoted
	card := rel.PeerCard
	if finalize {
		delete(r.promotions, key)
	}
	r.promotionsMu.Unlock()
	if err := r.Cli.SendRelPromote(ctx, toUserID, myCard); err != nil {
		client.Dbg("rel_promote: send to %s FAILED: %v", r.MemberName(key), err)
	}
	if finalize && r.OnFinalizePromotion != nil {
		_ = r.OnFinalizePromotion(key, card)
	}
	return true
}

// MemberDevice returns the device of member key, as the host showed it
// and this client accepted it, ok=false while the member is offline or its
// device is not recognized yet, as memberDevice in tui.go.
func (r *RoomState) MemberDevice(key shared.HexKey) (keymodel.DevicePub, bool) {
	if r.Cli == nil {
		return keymodel.DevicePub{}, false
	}
	uid := r.Cli.LookupUserID(key)
	if uid == "" {
		return keymodel.DevicePub{}, false
	}
	return r.Cli.MemberDevice(uid)
}

// MemberDeviceKnown reports whether MemberDevice finds key's device: the
// only gate for being a recipient of files, as memberDeviceKnown in
// tui.go.
func (r *RoomState) MemberDeviceKnown(key shared.HexKey) bool {
	_, ok := r.MemberDevice(key)
	return ok
}

// AckedByFor returns a copy of the set of members that confirmed receipt
// of our message with this msgID (nil if msgID is not tracked), the only
// safe way to read Line.AckedBy outside this file: registerAck changes it
// under linesMu from the network goroutine, while screens/room_tab.go
// reads it on the Fyne UI thread when the "✓N" counter is tapped.
func (r *RoomState) AckedByFor(msgID uint64) map[shared.HexKey]bool {
	r.linesMu.Lock()
	defer r.linesMu.Unlock()
	line := r.pendingAckLines[msgID]
	if line == nil {
		return nil
	}
	out := make(map[shared.HexKey]bool, len(line.AckedBy))
	maps.Copy(out, line.AckedBy)
	return out
}

// AllInvitedDeclined reports whether EVERY invitee has explicitly declined:
// the timeout alone is not a final answer for the host.
func (r *RoomState) AllInvitedDeclined() bool {
	invited := r.InvitedKeys()
	if len(invited) == 0 {
		return false
	}
	r.memberStatesMu.Lock()
	defer r.memberStatesMu.Unlock()
	for _, u := range invited {
		if r.memberStates[u] != "declined" {
			return false
		}
	}
	return true
}

// TryMarkNoJoinPrompted returns true only the first time it is called on
// this room: both the timeout (screens.ConnectRoom) and a decline that
// exhausts all invitees (security.applyInviteDeclined) may fire almost
// together, and only the first must show the host the close popup.
func (r *RoomState) TryMarkNoJoinPrompted() bool {
	r.noJoinMu.Lock()
	defer r.noJoinMu.Unlock()
	if r.noJoinPrompted {
		return false
	}
	r.noJoinPrompted = true
	return true
}

// ResetNoJoinPrompted allows a new popup later; called when the host
// answers "No, keep waiting": a later decline that exhausts the remaining
// invitees must be able to ask again.
func (r *RoomState) ResetNoJoinPrompted() {
	r.noJoinMu.Lock()
	r.noJoinPrompted = false
	r.noJoinMu.Unlock()
}

// wakeCooldown is the minimum span between two reconnects forced by
// TriggerReconnect, the same as the sender's wake scan interval: a wake
// received and a failed probe close together cause one reconnect.
const wakeCooldown = 30 * time.Second

// TriggerReconnect forces a reconnection of the room by closing the current
// WS connection (Cli.Close, not r.Ctx: cancelling the context would make
// RunWithReconnect exit instead of retrying). The running RunWithReconnect
// cycle sees the read fail and retries by itself, the same path as a real
// disconnection. Two callers, one shared cooldown:
//   - the "wake" case in tui.go (knockMsg): a peer sees us "red" and asks
//     us to retry, useful when our connection looks healthy from here but
//     not from the other side (no local error that would trigger a retry).
//   - screens.runRoomWatchdog, when the active keepalive probe (cli.Ping)
//     fails or times out, as the desktop ping watchdog (tui.go,
//     pingWatchdogTickMsg, roomErrMsg).
//
// Returns false (no action) if another reconnect fired recently, see
// wakeCooldown. A wake goes through TriggerReconnectOnWake.
func (r *RoomState) TriggerReconnect() bool {
	r.wakeMu.Lock()
	if time.Since(r.lastWakeActedAt) < wakeCooldown {
		r.wakeMu.Unlock()
		return false
	}
	r.lastWakeActedAt = time.Now()
	r.wakeMu.Unlock()
	if r.Cli != nil {
		r.Cli.Close()
	}
	return true
}

// TriggerReconnectOnWake is TriggerReconnect for a received wake knock,
// as the "wake" case in tui.go: a frame received within wakeCooldown
// proves the connection alive, the wake was sent before it came up and
// arrived late (a knock over Tor/I2P can take longer than the
// connection itself), so it is ignored instead of dropping a working
// session. A peer still seeing us down sends another wake on its next
// scan.
func (r *RoomState) TriggerReconnectOnWake() bool {
	if time.Since(r.LastActivity()) < wakeCooldown {
		return false
	}
	return r.TriggerReconnect()
}

// ForceReconnect reconnects the room AND schedules a full senderKey
// rotation as soon as the reconnection is confirmed by the next "init"
// frame (Dispatch, "init" case), the Android equivalent of /grp-reconnect
// (tui.go: cmdReconnect). Unlike TriggerReconnect (passive use by the
// "wake" mechanism, with a cooldown so a peer is not flooded), this is an
// EXPLICIT user action: no cooldown, always run at once. A plain
// reconnection is not enough to unlock a chat that no longer decrypts:
// StorePeerSenderKey (internal/client) does NOT reset the ratchet state if
// the announced key has the same keyID as the known one; only a REALLY new
// key (RotateSenderKey, not a resend of the same) makes both sides restart
// from an agreed state.
func (r *RoomState) ForceReconnect() {
	r.rekeyOnNextInit.Store(true)
	if r.Cli != nil {
		r.Cli.Close()
	}
}

// HostedHere reports whether this device hosts the room.
func (r *RoomState) HostedHere() bool { return r.HostKey == r.MyKey }

// IsMember reports whether key is one of the room's members.
func (r *RoomState) IsMember(key shared.HexKey) bool {
	return slices.ContainsFunc(r.MembersSnapshot(), func(mi shared.MemberInfo) bool { return MemberKey(mi) == key })
}

// IsBanned reports whether the member with this key was removed with
// /grp-ban.
func (r *RoomState) IsBanned(key shared.HexKey) bool {
	r.memberStatesMu.Lock()
	defer r.memberStatesMu.Unlock()
	return r.memberStates[key] == "banned"
}

// StartPing prepares the state for a new session of nProbes probes toward
// a peer, as doPing in tui.go. ok=false if a previous session has not
// ended (one /grp-ping at a time per room, as on desktop:
// model.pingTotal > 0). seqBase is the base of the sequence numbers: the
// caller sends the real probes through Cli.SendPingProbe(seqBase+i); this
// method only prepares the state applyPong will check.
func (r *RoomState) StartPing(nProbes int, seqBase uint64) bool {
	r.pingMu.Lock()
	defer r.pingMu.Unlock()
	if r.pingTotal > 0 {
		return false
	}
	r.pingPending = make(map[uint64]bool, nProbes)
	for i := uint64(0); i < uint64(nProbes); i++ {
		r.pingPending[seqBase+i] = true
	}
	r.pingRTTs = r.pingRTTs[:0]
	r.pingTotal = nProbes
	return true
}

// registerSentLine records one of our lines just sent or echoed for ACK
// tracking; called by parseMessage right after building the line, BEFORE
// it is stored with AppendLine (same order as model.pendingAckLines on
// desktop).
func (r *RoomState) registerSentLine(line *Line) {
	r.linesMu.Lock()
	if r.pendingAckLines == nil {
		r.pendingAckLines = make(map[uint64]*Line)
	}
	r.pendingAckLines[line.MsgID] = line
	r.linesMu.Unlock()
}

// registerAck adds username to the AckedBy set of our line matching
// msgID, if known; returns nil if msgID is not tracked (duplicate ack,
// late after a session change, or a msgID never ours).
func (r *RoomState) registerAck(msgID uint64, key shared.HexKey) *Line {
	r.linesMu.Lock()
	defer r.linesMu.Unlock()
	line := r.pendingAckLines[msgID]
	if line == nil {
		return nil
	}
	if line.AckedBy == nil {
		line.AckedBy = make(map[shared.HexKey]bool)
	}
	line.AckedBy[key] = true
	return line
}

// roomSlotBusyRetryInterval is the FIXED (not exponential) interval
// between attempts when client.ErrAlreadyConnectedElsewhere keeps us from
// (re)entering a room, the same value as tui.go:roomSlotBusyRetryInterval:
// the only event that resolves it is the OTHER device disconnecting, never
// a network issue.
const roomSlotBusyRetryInterval = 20 * time.Second

// RunWithReconnect reads frames from the connection for the whole life of
// r.Ctx, updating the state through Dispatch and storing every line with
// AppendLine. It is started ONCE per RoomState, by whoever creates the
// connection (screens.ConnectRoom), NEVER by a screen showing it again:
// the client has a single reader, and a second parallel start would split
// incoming frames between two goroutines. On disconnection it tries to
// reconnect (client.ConnectWithRetry, the usual backoff: 90s per attempt,
// 20s initial wait doubling) instead of leaving the room dead, mainly for
// Android suspended in the background with the WS connection dropped.
func (r *RoomState) RunWithReconnect() {
	go r.runSenderKeyRotationLoop()
	go r.runRetryPendingLoop()
	for {
		var lastErr error
		r.Listen(func(raw map[string]any) {
			typ, _ := raw["type"].(string)
			ev := r.Dispatch(raw)
			if ev.Line != nil {
				r.AppendLine(ev.Line)
			}
			for _, l := range ev.Lines {
				r.AppendLine(l)
			}
			if ev.UsersChanged {
				r.notify(Event{UsersChanged: true})
			}
			if ev.AckedLine != nil {
				r.notify(Event{AckedLine: ev.AckedLine})
			}
			if typ == "message" && r.OnChatMessage != nil {
				r.OnChatMessage()
			}
		}, func(err error) { lastErr = err })
		if r.Ctx.Err() != nil {
			return
		}
		if errors.Is(lastErr, client.ErrNotRoomMember) {
			r.endMembership()
			return
		}
		// Nobody is shown online until the "init" of the new connection,
		// as the reconnect in tui.go (roomErrMsg, cmdReconnect).
		r.usersMu.Lock()
		r.online = nil
		r.usersMu.Unlock()
		r.notify(Event{UsersChanged: true})
		r.AppendLine(&Line{System: true, Text: fmt.Sprintf(i18n.T("android.room_reconnecting"), lastErr)})
	retryLoop:
		for {
			err := r.Cli.ConnectWithRetry(r.Ctx, 5, func(attempt int, _ error) {
				r.AppendLine(&Line{System: true, Text: fmt.Sprintf(i18n.T("android.room_reconnect_attempt"), attempt, 5)})
			})
			if err == nil {
				break retryLoop
			}
			// Slot taken by another of OUR devices in this room (one device per
			// identity per room, as tui.go:waitAndRetrySlot). ConnectWithRetry returns
			// AT ONCE on this specific error (see client.ConnectWithRetry), never after
			// spending its 5 attempts with exponential backoff; here it retries at a
			// fixed interval, indefinitely, never a final error.
			if errors.Is(err, client.ErrAlreadyConnectedElsewhere) {
				wait := roomSlotBusyRetryInterval
				r.AppendLine(&Line{System: true, Text: fmt.Sprintf(i18n.T("tui.err_room_slot_busy"), r.GroupID, int(wait.Seconds()))})
				select {
				case <-r.Ctx.Done():
					return
				case <-time.After(wait):
				}
				continue retryLoop
			}
			if errors.Is(err, client.ErrNotRoomMember) {
				r.endMembership()
				return
			}
			r.AppendLine(&Line{System: true, Text: fmt.Sprintf(i18n.T("android.room_reconnect_failed"), err)})
			return
		}
		r.AppendLine(&Line{System: true, Text: i18n.T("android.room_reconnected")})
	}
}

// endMembership ends the room after client.ErrNotRoomMember, as tui.go
// leaveRemovedRoom: nobody shown online, delivery queue emptied, the
// connection closed, OnNotMember told.
func (r *RoomState) endMembership() {
	r.usersMu.Lock()
	r.online = nil
	r.usersMu.Unlock()
	r.notify(Event{UsersChanged: true})
	r.Cli.DropPending()
	r.Cli.Close()
	if r.OnNotMember != nil {
		r.OnNotMember()
	}
}

// retryPendingInterval: the same rate as the desktop cycle (tui.go:
// retryPendingInterval). It makes RetryDue/FlushDeferredKeyDistributions
// fire: a message not yet taken in charge by the server (roomDelivery) is
// resent on backoff, and a deferred sender_key (RotateSenderKey with a peer
// still queued) is delivered once the queue empties.
const retryPendingInterval = 5 * time.Second

// runRetryPendingLoop periodically retries the messages not yet taken in
// charge by the server and sends the deferred sender_keys whose peer now
// has no pending messages, as cmdRetryPending in tui.go.
func (r *RoomState) runRetryPendingLoop() {
	t := time.NewTicker(retryPendingInterval)
	defer t.Stop()
	escalated := false
	for {
		select {
		case <-r.Ctx.Done():
			return
		case <-t.C:
			if r.HostKey != r.MyKey && !r.Cli.HostStillValid() {
				if r.OnHostRevoked != nil {
					r.OnHostRevoked()
				}
				return
			}
			r.Cli.RetryDue(r.Ctx)
			r.Cli.FlushDeferredKeyDistributions(r.Ctx)
			r.FlushOutbox()
			r.RetrySenderKeyDistribution()
			escalated = r.checkPendingEscalation(escalated)
		}
	}
}

// checkPendingEscalation calls OnPendingEscalation when escalationStep
// says so for the oldest unconfirmed message, and returns the new
// escalated state.
func (r *RoomState) checkPendingEscalation(escalated bool) bool {
	age, has := r.Cli.OldestPendingAge()
	fire, next := escalationStep(age, has, escalated, PendingEscalationAge())
	if fire && r.OnPendingEscalation != nil {
		r.OnPendingEscalation()
	}
	return next
}

// escalationStep decides the pending warning: it fires once when the
// oldest unconfirmed message (age, has) passes limit, and not again
// until a stretch with every message confirmed (has false) resets it.
func escalationStep(age time.Duration, has, escalated bool, limit time.Duration) (fire, next bool) {
	if !has {
		return false, false
	}
	if age >= limit && !escalated {
		return true, true
	}
	return false, escalated
}

// SendSenderKeyLogged sends the current sender_key to uid on the reliable
// channel (Client.SendSenderKeyReliable) and records the result, as
// senderKeySentMsg/tab.senderKeySent in tui.go: the peer's ability to
// decrypt ANY of our messages depends on it. Called both by the direct call
// sites ("init"/"user_joined" cases, dispatch.go) and by the periodic
// retry (RetrySenderKeyDistribution below).
func (r *RoomState) SendSenderKeyLogged(uid string, key shared.HexKey) {
	if err := r.Cli.SendSenderKeyReliable(r.Ctx, uid); err != nil {
		client.Dbg("sender_key: send to %s FAILED: %v", r.MemberName(key), err)
		return
	}
	if key == "" {
		return
	}
	r.senderKeySentMu.Lock()
	if r.senderKeySent == nil {
		r.senderKeySent = make(map[shared.HexKey]bool)
	}
	r.senderKeySent[key] = true
	r.senderKeySentMu.Unlock()
}

// ResetSenderKeySent clears the "sent successfully" state for ALL peers;
// called after each successful RotateSenderKey (a successful send of the
// previous key says nothing about the new one, as senderKeyRotatedMsg on
// desktop).
func (r *RoomState) ResetSenderKeySent() {
	r.senderKeySentMu.Lock()
	r.senderKeySent = nil
	r.senderKeySentMu.Unlock()
}

// RetrySenderKeyDistribution retries SendSenderKeyLogged toward every room
// member whose first send never succeeded, as
// cmdRetrySenderKeyDistribution in tui.go.
func (r *RoomState) RetrySenderKeyDistribution() {
	for _, key := range r.OnlineSnapshot() {
		if key == r.MyKey {
			continue
		}
		r.senderKeySentMu.Lock()
		sent := r.senderKeySent[key]
		r.senderKeySentMu.Unlock()
		if sent {
			continue
		}
		userID := r.Cli.LookupUserID(key)
		if userID == "" {
			continue
		}
		go r.SendSenderKeyLogged(userID, key)
	}
}

// runSenderKeyRotationLoop periodically rotates the room's senderKey, the
// Android equivalent of tea.Tick(m.senderKeyInterval, ...) on desktop, for
// the intra-session forward secrecy of rooms left open for a long time.
// Errors are ignored, as on desktop (cmdRotateSenderKeys): the next
// rotation retries by itself.
func (r *RoomState) runSenderKeyRotationLoop() {
	interval := SenderKeyRotationInterval()
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.Ctx.Done():
			return
		case <-t.C:
			if err := r.Cli.RotateSenderKey(r.Ctx); err == nil {
				r.ResetSenderKeySent()
			}
		}
	}
}

// sessionName is the display name of the member behind a session userID,
// its short userID when the session is unknown.
func (r *RoomState) sessionName(userID string) string {
	if key := r.Cli.LookupMemberKey(userID); key != "" {
		return r.MemberName(key)
	}
	return client.ShortUID(userID)
}
