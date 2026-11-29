package security

import (
	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
)

// ChangeNetPassword seals this device's network key under newPassword (the
// touch equivalent of /sec-passwd's network password choice), then signs with
// it the siblings not signed yet and wakes the device channel to relay them.
// In the decoy session it changes nothing.
func ChangeNetPassword(st *appstate.State, oldPassword, newPassword string) error {
	if st.KS.IsDuress {
		return nil
	}
	if err := st.Session.ChangeNetPassword(st.KsPath, oldPassword, newPassword); err != nil {
		return err
	}
	if labels := devicenet.SignSiblings(st.Session, st.KsPath, newPassword); len(labels) > 0 {
		st.AppendConsoleEvent(devicenet.SiblingsSignedLine(labels))
		if st.Device != nil {
			st.Device.Wake()
		}
	}
	return nil
}
