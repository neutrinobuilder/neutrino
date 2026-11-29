package security

import (
	"context"

	"neutrino/androidapp/appstate"
	"neutrino/internal/devicenet"
)

// RunIndoorSync runs one LAN sync window with another device hosting
// the same identity (devicenet.RunIndoorSync): on a real identity it
// checks netPassword, signs the siblings not signed yet, exchanges
// address book, known devices and sibling entries, endorses the peer's
// and wakes the device channel. Blocks until the first exchange or the
// end of the window (indoor.SyncWindow); the caller runs it on its own
// goroutine.
func RunIndoorSync(ctx context.Context, st *appstate.State, netPassword string) error {
	return devicenet.RunIndoorSync(ctx, st.Session, st.KsPath, st.Config, netPassword, func(labels []string) {
		st.AppendConsoleEvent(devicenet.SiblingsSignedLine(labels))
	}, func(backs [][]byte) {
		if st.Device != nil {
			for _, id := range backs {
				st.Device.SiblingBack(id)
			}
			st.Device.Wake()
		}
	})
}

// SetDeviceLabel sets the name of THIS device (shown to the other devices
// of the same identity after an "indoor" sync).
func SetDeviceLabel(st *appstate.State, label string) error {
	return st.Session.SaveDeviceLabel(st.KsPath, label)
}
