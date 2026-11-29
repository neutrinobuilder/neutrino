package security

import (
	"context"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
	"neutrino/internal/keymodel"
)

// RequestRemoval asks to remove device id of the own graph, saves, sends
// the request to the contacts at once and lets the device channel carry
// it to the siblings with the identity's next update, as
// /sec-device-remove on the desktop.
func RequestRemoval(st *appstate.State, id keymodel.KeyID, kind keymodel.RemovalKind, since time.Time) error {
	if err := st.KS.RequestRemoval(id, kind, since); err != nil {
		return err
	}
	if err := st.SaveKS(); err != nil {
		return err
	}
	if st.Transport != nil {
		devicenet.PushGraphNews(context.Background(), st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
	}
	if st.Device != nil {
		st.Device.Saved()
	}
	return nil
}
