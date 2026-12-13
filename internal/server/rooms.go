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

package server

import (
	"bytes"
	"neutrino/internal/keymodel"
	"sync"
	"time"

	"neutrino/internal/shared"
)

// roomState is the hub + session store for a single room.
type roomState struct {
	hub      *Hub
	sessions *SessionStore

	// delivery is this room's server-side reliable delivery queue for
	// broadcast messages (gseq + per-contact queue, see delivery.go),
	// lives for the same duration as hub/sessions, zeroed together with
	// them when the room empties out (releaseRoomIfEmptyLocked).
	delivery *roomDelivery

	// slotMu/slots enforce "one device per identity per room", key
	// the member's identityPub, value
	// the device+session currently occupying that slot. Dedicated lock
	// (not RoomRegistry.mu): this structure lives for the duration of the
	// runtime room, read/written by every incoming/outgoing connection
	// independently of operations on members (AddMember/RemoveMember),
	// which stay under RoomRegistry.mu.
	slotMu sync.Mutex
	slots  map[shared.HexKey]identitySlot
}

// identitySlot registers which session currently occupies an identity's
// slot in a room, see roomState.ClaimIdentitySlot.
type identitySlot struct {
	userID   string
	deviceID []byte
}

// ClaimIdentitySlot enforces "one device per identity per room": if a
// DIFFERENT device of the same identityPub already occupies the slot,
// rejects (ok=false), the caller (ws.go) must close the just-arrived
// connection without registering it, never let it in. If the slot is free,
// or occupied by the SAME device (same deviceID, a genuine reconnection:
// new session user_id, same physical device), claims it for userID and
// returns a non-empty evictUserID when a previous session already existed
// and needs to be explicitly replaced (Hub.conns is keyed by userID: a new
// userID doesn't overwrite the old one in the Hub's map on its own, it must
// be kicked). Also registers identityPub as reachable at userID in
// rs.delivery (SetLive), roomDelivery.Dispatch/RetryAndEvict use it to
// know who to immediately deliver the backlog to for a member who just
// (re)connected. Empty identityPub (should never happen for a real member,
// but missing data must never block a connection) → no enforcement,
// always ok, and no registration in live (SetLive is a no-op on an empty
// identity).
func (rs *roomState) ClaimIdentitySlot(identityPub, deviceID []byte, userID string) (evictUserID string, ok bool) {
	if len(identityPub) == 0 {
		return "", true
	}
	key := shared.KeyOf(identityPub)
	rs.slotMu.Lock()
	if rs.slots == nil {
		rs.slots = make(map[shared.HexKey]identitySlot)
	}
	existing, has := rs.slots[key]
	if has && !bytes.Equal(existing.deviceID, deviceID) {
		rs.slotMu.Unlock()
		return "", false
	}
	if has {
		evictUserID = existing.userID
	}
	rs.slots[key] = identitySlot{userID: userID, deviceID: append([]byte(nil), deviceID...)}
	rs.slotMu.Unlock()
	rs.delivery.SetLive(identityPub, userID)
	return evictUserID, true
}

// ReleaseIdentitySlot frees identityPub's slot ONLY if userID still owns
// it, a more recent reconnection of the SAME identity (already "evicted"
// by ClaimIdentitySlot above, with a new userID) may have already replaced
// this entry before the OLD session's disconnection defer gets here:
// without this check it would erase the new, just-registered session's
// slot instead of its own. Same guard applied to rs.delivery.ClearLive: a
// late release must not erase the already-replaced session from live.
func (rs *roomState) ReleaseIdentitySlot(identityPub []byte, userID string) {
	if len(identityPub) == 0 {
		return
	}
	key := shared.KeyOf(identityPub)
	rs.slotMu.Lock()
	if cur, ok := rs.slots[key]; ok && cur.userID == userID {
		delete(rs.slots, key)
	}
	rs.slotMu.Unlock()
	rs.delivery.ClearLive(identityPub, userID)
}

// roomMember is an identity invited to a room: its identity key and the
// label (username) the host assigned to it.
type roomMember struct {
	identityPub []byte
	label       string
}

// roomEntry groups the members of the same room (roomID) and the shared
// runtime state, created lazily on the first successful connection.
type roomEntry struct {
	members []roomMember
	state   *roomState
}

// RoomRegistry manages isolated chat rooms on a single server. Each room is
// identified by a stable roomID and holds the identities invited to it:
// a device enters only if it is a valid device of one of them, which the
// handshake checks with the host's own graph (see RoomAuth).
type RoomRegistry struct {
	mu    sync.RWMutex
	rooms map[string]*roomEntry // roomID → entry
}

// NewRoomRegistry creates an empty registry.
func NewRoomRegistry() *RoomRegistry {
	return &RoomRegistry{
		rooms: make(map[string]*roomEntry),
	}
}

// AddMember invites identityPub to roomID with label (creates the entry if
// it doesn't exist); for an identity already invited it updates the label.
func (r *RoomRegistry) AddMember(roomID string, identityPub []byte, label string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.rooms[roomID]
	if !ok {
		e = &roomEntry{}
		r.rooms[roomID] = e
	}
	for i := range e.members {
		if bytes.Equal(e.members[i].identityPub, identityPub) {
			e.members[i].label = label
			return
		}
	}
	e.members = append(e.members, roomMember{identityPub: append([]byte(nil), identityPub...), label: label})
}

// RemoveMember permanently removes identityPub from roomID: its devices
// can no longer enter until it is invited again. Used by /grp-ban. Also
// forgets any backlog queued for it and releases the room's runtime state
// (see releaseRoomIfEmptyLocked) if it has no more active connections; a
// room with no member left is removed from the registry.
func (r *RoomRegistry) RemoveMember(roomID string, identityPub []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.rooms[roomID]
	if !ok {
		return
	}
	kept := e.members[:0]
	for _, m := range e.members {
		if bytes.Equal(m.identityPub, identityPub) {
			if e.state != nil {
				e.state.delivery.Forget(m.identityPub)
			}
			continue
		}
		kept = append(kept, m)
	}
	e.members = kept
	r.releaseRoomIfEmptyLocked(roomID, e)
}

// RenameMember moves, in every room, the member with identity key
// oldPub to newPub, with its backlog: the member replaced its root. Its
// sessions, opened under oldPub, are closed as for a device no longer
// valid (the members rotate their sender_key); its devices still valid
// enter again under newPub.
func (r *RoomRegistry) RenameMember(oldPub, newPub []byte) {
	r.mu.Lock()
	var hubs []*Hub
	var users []string
	for _, e := range r.rooms {
		for i := range e.members {
			if !bytes.Equal(e.members[i].identityPub, oldPub) {
				continue
			}
			e.members[i].identityPub = append([]byte(nil), newPub...)
			if e.state == nil {
				continue
			}
			e.state.delivery.Rename(oldPub, newPub)
			for _, sess := range e.state.sessions.GetAll() {
				if bytes.Equal(sess.IdentityPub, oldPub) {
					hubs, users = append(hubs, e.state.hub), append(users, sess.UserID)
				}
			}
		}
	}
	r.mu.Unlock()
	for i, h := range hubs {
		h.KickDevice(users[i])
	}
}

// Member returns the label of identityPub in roomID, ok=false if the room
// does not exist or identityPub is not one of its members.
func (r *RoomRegistry) Member(roomID string, identityPub []byte) (label string, ok bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, exists := r.rooms[roomID]
	if !exists {
		return "", false
	}
	for _, m := range e.members {
		if bytes.Equal(m.identityPub, identityPub) {
			return m.label, true
		}
	}
	return "", false
}

// releaseRoomIfEmptyLocked is the common body of ReleaseRoomIfEmpty and
// RemoveMember, run under r.mu already held by the caller. If the room
// still has active connections it does nothing; otherwise, with no member
// left, the whole entry is removed; otherwise only the runtime state
// (hub+sessions, already empty) is zeroed, and GetOrCreateRoom recreates
// an empty one on the next connection.
func (r *RoomRegistry) releaseRoomIfEmptyLocked(roomID string, e *roomEntry) {
	if e.state != nil && e.state.hub.ConnCount() > 0 {
		return
	}
	if len(e.members) == 0 {
		delete(r.rooms, roomID)
		return
	}
	e.state = nil
}

// ReleaseRoomIfEmpty releases roomID's runtime state if, at this moment, it
// has no more active connections, called from ws.go's message loop right
// after a member disconnects from a room (see releaseRoomIfEmptyLocked for
// the logic). No-op if roomID doesn't exist or still has active
// connections.
func (r *RoomRegistry) ReleaseRoomIfEmpty(roomID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.rooms[roomID]
	if !ok {
		return
	}
	r.releaseRoomIfEmptyLocked(roomID, e)
}

// KickMember forcibly disconnects userID from room roomID, if currently
// connected, see Hub.Kick for the mechanism. Returns false if the room
// doesn't have a runtime state yet (nobody ever connected) or the user
// isn't among the active connections right now: not an error, the caller
// removes the member with RemoveMember regardless.
func (r *RoomRegistry) KickMember(roomID, userID string) bool {
	r.mu.RLock()
	e, ok := r.rooms[roomID]
	r.mu.RUnlock()
	if !ok || e.state == nil {
		return false
	}
	if sess, ok := e.state.sessions.Get(userID); ok && len(sess.IdentityPub) > 0 {
		e.state.delivery.Forget(sess.IdentityPub)
	}
	return e.state.hub.Kick(userID)
}

// MemberIdentities returns the identityPubs of all members of roomID.
// Used by roomDelivery.Dispatch (ws.go) as the recipient list for a
// broadcast: a member stays a recipient even while temporarily offline,
// see the comment on Dispatch. nil if roomID has no entry.
func (r *RoomRegistry) MemberIdentities(roomID string) [][]byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.rooms[roomID]
	if !ok {
		return nil
	}
	out := make([][]byte, 0, len(e.members))
	for _, m := range e.members {
		out = append(out, m.identityPub)
	}
	return out
}

// GetOrCreateRoom returns the room for the given roomID, creating it if it doesn't exist.
func (r *RoomRegistry) GetOrCreateRoom(roomID string) *roomState {
	r.mu.RLock()
	e, ok := r.rooms[roomID]
	var fastState *roomState
	if ok {
		fastState = e.state
	}
	r.mu.RUnlock()
	if fastState != nil {
		return fastState
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok = r.rooms[roomID]
	if !ok {
		e = &roomEntry{}
		r.rooms[roomID] = e
	}
	if e.state == nil {
		e.state = &roomState{hub: NewHub(), sessions: NewSessionStore(), delivery: newRoomDelivery()}
	}
	return e.state
}

// CleanupStaleSessions removes, across all rooms, the sessions that
// SessionStore.CleanupStale considers idle for more than timeout, a
// backup safety net, not the primary cleanup mechanism: that remains the
// per-connection ping/pong watchdog (ws.go, handleWS, a failed ping
// cancels ctx, which unblocks the message loop and triggers the defer that
// already calls room.sessions.Remove) and covers almost all normal
// disconnection cases, clean or silent, on its own. This exists only for a
// session whose removal via defer never fired for some reason. Returns
// the total number of sessions removed across all rooms.
func (r *RoomRegistry) CleanupStaleSessions(timeout time.Duration) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	removed := 0
	for _, e := range r.rooms {
		if e.state != nil {
			removed += e.state.sessions.CleanupStale(timeout)
		}
	}
	return removed
}

// RetryDelivery runs roomDelivery.RetryAndEvict on every room with active
// runtime state, meant for a periodic ticker on RunOnListener's side,
// same cadence as the retry cycle already used client-side
// (retryPendingInterval, tui.go) to stay consistent with the same backoff.
func (r *RoomRegistry) RetryDelivery() {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.rooms {
		if e.state != nil {
			e.state.delivery.RetryAndEvict(e.state.hub)
		}
	}
}

// QueuedForLive counts, across all rooms, the messages still queued
// toward the members connected now.
func (r *RoomRegistry) QueuedForLive() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, e := range r.rooms {
		if e.state != nil {
			n += e.state.delivery.queuedForLive()
		}
	}
	return n
}

// TotalSessions counts the active sessions across all rooms.
func (r *RoomRegistry) TotalSessions() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, e := range r.rooms {
		if e.state != nil {
			n += e.state.sessions.Count()
		}
	}
	return n
}

// DeviceChecker is implemented by the Keys of a server that can tell
// whether a device is still valid for its identity.
type DeviceChecker interface {
	StillValid(identityPub []byte, dev keymodel.DevicePub) bool
}

// ExpelDevices disconnects, in every room, the sessions whose device
// check no longer holds valid for its identity, and returns how many. The
// member stays: any of its valid devices can connect.
func (r *RoomRegistry) ExpelDevices(check DeviceChecker) int {
	r.mu.RLock()
	var states []*roomState
	for _, e := range r.rooms {
		if e.state != nil {
			states = append(states, e.state)
		}
	}
	r.mu.RUnlock()
	n := 0
	for _, st := range states {
		for _, sess := range st.sessions.GetAll() {
			m, err := keymodel.DecodeMember(sess.Member)
			if err != nil || check.StillValid(sess.IdentityPub, m.Cert.Device) {
				continue
			}
			if st.hub.KickDevice(sess.UserID) {
				n++
			}
		}
	}
	return n
}
