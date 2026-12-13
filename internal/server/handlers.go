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
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"neutrino/internal/shared"
)

type appCtx struct {
	registry *RoomRegistry
	limiter  *RateLimiter
	// keys opens the knocks this device receives and authenticates the
	// devices entering its rooms (nil = neither).
	keys                Keys
	knockCh             chan<- shared.KnockPayload // nil if the server doesn't support knocks
	pingInterval        time.Duration              // WS keepalive interval
	cleanupInterval     time.Duration              // rate limiter + stale session cleanup interval
	sessionStaleTimeout time.Duration              // threshold for RoomRegistry.CleanupStaleSessions, see ServerConfig.SessionStaleTimeout
	// silenced (nil = never silenced): see ServerConfig.Silenced, if
	// isSilenced() is true, every entry point closes immediately with no
	// protocol response, before touching any key.
	silenced func() bool
}

func (a *appCtx) isSilenced() bool {
	return a.silenced != nil && a.silenced()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// GET /health
func (a *appCtx) handleHealth(w http.ResponseWriter, r *http.Request) {
	if a.isSilenced() {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"users":  a.registry.TotalSessions(),
	})
}

// maxKnockBodyBytes limits POST /knock's HTTP body, with room for the
// largest knock (identity cards and device graphs, hybrid-encrypted and
// base64-encoded): a body truncated by io.LimitReader fails to unmarshal
// and the knock fails with HTTP 400. The rate limiter (10
// requests/minute per IP, see a.limiter below) remains the primary
// anti-flood defense on this pre-authentication endpoint, not the size of
// a single body.
const maxKnockBodyBytes = 512 << 10

// maxDeviceSyncBodyBytes limits POST /device-sync's body: a whole address
// book with every contact's device graph. Applied only after the header tag
// has proven the sender holds this identity's key.
const maxDeviceSyncBodyBytes = 8 << 20

// KnockOpener opens the knocks a device receives. Open checks the tag,
// decrypts and checks the sender; it returns an error wrapping
// shared.ErrKnockUnknown for a knock from no known device, answered with
// the same 202 as a knock processed, so that the endpoint never tells a
// contact from a stranger. OwnTag reports
// whether a tag comes from a device of this same identity.
type KnockOpener interface {
	Open(body []byte) (shared.KnockPayload, error)
	OwnTag(tag []byte) bool
	// Undelivered forgets a knock opened but not delivered, so that the
	// sender's retry of the same knock is not taken for a copy.
	Undelivered(body []byte)
}

// Keys is what the server needs from this device's keys: opening knocks
// and authenticating the devices that enter its rooms.
type Keys interface {
	KnockOpener
	RoomAuth
}

// POST /knock, receives a JSON envelope (shared.KnockEnvelope): a
// plaintext tag between the sender and this device plus a payload sealed
// to this device.
func (a *appCtx) handleKnock(w http.ResponseWriter, r *http.Request) {
	if a.isSilenced() {
		http.NotFound(w, r)
		return
	}
	if !a.limiter.AllowRequest(r.RemoteAddr) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if a.knockCh == nil || a.keys == nil {
		http.Error(w, "not supported", http.StatusNotImplemented)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxKnockBodyBytes))
	if err != nil || len(body) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.deliverKnock(w, body)
}

// POST /device-sync, a knock from another device of this same identity
// (see shared.DeviceSyncPath). The tag in the header must be this
// identity's own, checked before reading anything else: a mismatch gets
// the same 202 as a non-mutual knock, so the endpoint reveals nothing.
// Only then the body may be as large as an address book.
func (a *appCtx) handleDeviceSync(w http.ResponseWriter, r *http.Request) {
	if a.isSilenced() {
		http.NotFound(w, r)
		return
	}
	if !a.limiter.AllowRequest(r.RemoteAddr) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if a.knockCh == nil || a.keys == nil {
		http.Error(w, "not supported", http.StatusNotImplemented)
		return
	}
	tag, err := base64.StdEncoding.DecodeString(r.Header.Get(shared.DeviceSyncTagHeader))
	if err != nil || len(tag) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !a.keys.OwnTag(tag) {
		dbg("device-sync: tag not from our own identity, discarded")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDeviceSyncBodyBytes+1))
	if err != nil || len(body) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) > maxDeviceSyncBodyBytes {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	var env shared.KnockEnvelope
	if err := json.Unmarshal(body, &env); err != nil || !hmac.Equal(env.Tag, tag) || env.Payload == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.deliverKnock(w, body)
}

// deliverKnock opens a knock and hands the payload to the knock channel,
// the part shared by POST /knock and POST /device-sync.
func (a *appCtx) deliverKnock(w http.ResponseWriter, body []byte) {
	payload, err := a.keys.Open(body)
	if errors.Is(err, shared.ErrKnockUnknown) {
		dbg("knock: not accepted, discarded (%v)", err)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if err != nil {
		dbg("knock: not opened: %v", err)
		http.Error(w, "invalid knock", http.StatusBadRequest)
		return
	}
	dbg("knock: decrypted successfully type=%q from=%s", payload.Type, payload.FromUsername)
	select {
	case a.knockCh <- payload:
		// No RoomRegistry registration here: whoever receives an invite
		// (this knock) connects only as a client toward the host who
		// invited them (knock.FromAddr); the host registers the members
		// on its own registry when it sends the invite.
		w.WriteHeader(http.StatusAccepted)
	default:
		dbg("knock: knockCh full, discarded type=%q from=%s", payload.Type, payload.FromUsername)
		a.keys.Undelivered(body)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}
}
