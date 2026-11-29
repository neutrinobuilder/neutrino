package security

import (
	"errors"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// ChangePassword replaces the identity password of the session's slot:
// oldPwd is verified against the unlocked slot, newPwd must not open any
// other slot of the file, then K_i is wrapped again under the file
// password and newPwd; the slot content is unchanged.
func ChangePassword(st *appstate.State, oldPwd, newPwd string) error {
	if !st.Session.VerifyPasswordIdentity(oldPwd) {
		return errors.New(i18n.T("cli.err_wrong_current_password"))
	}
	if !st.Session.PasswordIdentityAvailable(newPwd) {
		return errors.New(i18n.T("keystore.err_identity_password_collision"))
	}
	if err := st.Session.RewrapOwnSlot(st.Session.PasswordFile, newPwd); err != nil {
		return err
	}
	return st.SaveKS()
}
