package security

import (
	"errors"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// SetDuress changes the password of the file's decoy identity. The decoy
// always exists and cannot be removed; it is reached through the
// session's K_i_duress, its old password is never needed.
func SetDuress(st *appstate.State, newPwd string) error {
	if newPwd == "" {
		return errors.New(i18n.T("wizard.err_empty_duress_password"))
	}
	if !st.Session.PasswordIdentityAvailable(newPwd) {
		return errors.New(i18n.T("keystore.err_identity_password_collision"))
	}
	if err := st.Session.RewrapDuress(newPwd); err != nil {
		return err
	}
	return st.SaveKS()
}
