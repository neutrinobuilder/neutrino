package security

import (
	"errors"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// SetLockSecret sets or replaces the interface lock PIN. pin is already
// validated by the caller (digits only, at least 4, guaranteed by the
// numeric keypad of screens/locksetup.go); marker and position define the
// PIN's duress variant: a marker character inserted at a fixed position. A
// PIN equal to the identity password is refused.
func SetLockSecret(st *appstate.State, pin, marker string, position int) error {
	if st.Session.VerifyPasswordIdentity(pin) {
		return errors.New(i18n.T("tui.lock_same_as_real_cancelled"))
	}
	st.KS.SetLockSecret(pin, true, marker, position)
	return st.SaveKS()
}

// ClearLockSecret removes the interface lock PIN; the lock stays, unlocked
// by the identity password.
func ClearLockSecret(st *appstate.State) error {
	st.KS.ClearLockSecret()
	return st.SaveKS()
}
