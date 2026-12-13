package keymodel

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
)

// Confirmation codes prove that the user has a device in front of them:
// the requesting sibling seals a random nonce to the device's encryption
// key, only that device can open it, and it shows a code derived from the
// nonce and its own public key, which the user types on the requester.

const (
	// CodeLength is the number of characters of a confirmation code.
	CodeLength = 8
	// ChallengeLifetime is how long a challenge stays usable, in seconds.
	ChallengeLifetime int64 = 600
	// ChallengeAttempts is how many wrong codes a challenge accepts.
	ChallengeAttempts = 5
)

// Errors returned by a challenge.
var (
	ErrChallengeExpired   = errors.New("keymodel: confirmation code expired")
	ErrChallengeExhausted = errors.New("keymodel: too many wrong confirmation codes")
)

var codeAlphabet = base32.StdEncoding.WithPadding(base32.NoPadding)

// ConfirmationCode derives the code a device shows for a nonce.
func ConfirmationCode(nonce []byte, dev DevicePub) string {
	e := newEncoder("confirmation-code").bytes(nonce)
	dev.encode(e)
	return codeAlphabet.EncodeToString(hashOf(e.out()))[:CodeLength]
}

// Challenge is held by the requesting sibling while it waits for the code.
type Challenge struct {
	Nonce    []byte    `json:"nonce"`
	Device   DevicePub `json:"device"`
	Created  int64     `json:"created"`
	Attempts int       `json:"attempts"`
}

// NewChallenge creates a challenge for a device and the sealed nonce to
// send to it.
func NewChallenge(dev DevicePub, now int64) (*Challenge, string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	sealed, err := dev.Seal(nonce)
	if err != nil {
		return nil, "", err
	}
	return &Challenge{Nonce: nonce, Device: dev, Created: now}, sealed, nil
}

// OpenChallenge is run by the device being confirmed: it opens the sealed
// nonce and returns the code to show on its screen.
func OpenChallenge(k *DeviceKey, sealed string) (string, error) {
	nonce, err := k.Open(sealed)
	if err != nil {
		return "", err
	}
	return ConfirmationCode(nonce, k.Public()), nil
}

// Check verifies a typed code. Case and spaces are ignored.
func (c *Challenge) Check(typed string, now int64) (bool, error) {
	if now-c.Created > ChallengeLifetime {
		return false, ErrChallengeExpired
	}
	if c.Attempts >= ChallengeAttempts {
		return false, ErrChallengeExhausted
	}
	typed = strings.ToUpper(strings.ReplaceAll(typed, " ", ""))
	want := ConfirmationCode(c.Nonce, c.Device)
	if subtle.ConstantTimeCompare([]byte(typed), []byte(want)) == 1 {
		return true, nil
	}
	c.Attempts++
	if c.Attempts >= ChallengeAttempts {
		return false, ErrChallengeExhausted
	}
	return false, nil
}

// LeaveCode derives the code a device shows after leaving its network
// from its signed leave notice: the former siblings derive the same code
// from the notice they received, and the user types it on one of them to
// say the exit was theirs.
func LeaveCode(notice []byte) string {
	e := newEncoder("leave-code").bytes(notice)
	return codeAlphabet.EncodeToString(hashOf(e.out()))[:CodeLength]
}

// CodeMatches compares a typed code with want. Case and spaces are
// ignored.
func CodeMatches(typed, want string) bool {
	typed = strings.ToUpper(strings.ReplaceAll(typed, " ", ""))
	return subtle.ConstantTimeCompare([]byte(typed), []byte(want)) == 1
}
