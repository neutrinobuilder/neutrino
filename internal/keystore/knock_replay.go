package keystore

import (
	"crypto/sha256"
	"encoding/json"
	"errors"

	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

// knockMaxAge is how old the time a knock's sender signed may be for its
// event to be delivered: the clock difference accepted between devices
// (keymodel.ClockWindow) plus the sender's retries of the same knock
// (invite_queue_timeout, at most one hour).
const knockMaxAge = 2 * keymodel.ClockWindow

var (
	// ErrKnockReplay is returned for a copy of a knock already opened
	// within knockMaxAge.
	ErrKnockReplay = errors.New("keystore: knock already received")
	// ErrKnockStale is returned for a knock whose signed time is older
	// than knockMaxAge or ahead by more than keymodel.ClockWindow: its
	// signed graph items are applied, its event is not delivered.
	ErrKnockStale = errors.New("keystore: knock out of its time window")
)

// knockKey is the fingerprint of a sealed knock: a copy has the same.
func knockKey(env shared.KnockEnvelope) [32]byte {
	h := sha256.New()
	h.Write(env.Tag)
	h.Write([]byte(env.Payload))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// knockFresh reports whether a knock signed at ts is within its time
// window at the holder's time now.
func knockFresh(ts, now int64) bool {
	return now-ts <= knockMaxAge && ts-now <= keymodel.ClockWindow
}

// seenKnockLocked reports whether the knock with key k was opened within
// knockMaxAge, and drops the fingerprints older than that.
func (ks *Keystore) seenKnockLocked(k [32]byte, now int64) bool {
	for key, until := range ks.knockSeen {
		if until < now {
			delete(ks.knockSeen, key)
		}
	}
	_, ok := ks.knockSeen[k]
	return ok
}

// noteKnockLocked records the knock with key k as opened.
func (ks *Keystore) noteKnockLocked(k [32]byte, now int64) {
	if ks.knockSeen == nil {
		ks.knockSeen = map[[32]byte]int64{}
	}
	ks.knockSeen[k] = now + knockMaxAge
}

// ForgetKnock drops the fingerprint of the knock body: opened but not
// delivered (the receiver was busy), its sender's retry is not a copy.
func (ks *Keystore) ForgetKnock(body []byte) {
	var env shared.KnockEnvelope
	if json.Unmarshal(body, &env) != nil {
		return
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	delete(ks.knockSeen, knockKey(env))
}
