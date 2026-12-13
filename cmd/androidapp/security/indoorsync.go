package security

import (
	"context"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/multicastlock"
	"neutrino/internal/client"
	"neutrino/internal/devicenet"
)

// acquireMulticast and releaseMulticast hold the Wi-Fi multicast lock
// for the sync window: without it many phones drop the announcements of
// the other device.
var (
	acquireMulticast = multicastlock.Acquire
	releaseMulticast = multicastlock.Release
)

// RunIndoorSync runs one LAN sync window with another device hosting
// the same identity (devicenet.RunIndoorSync): on a real identity it
// checks netPassword and signs the siblings not signed yet; two valid
// devices exchange address book, known devices and sibling entries and
// wake the device channel, a device to confirm is confirmed with the
// code it shows (prompts.ShowCode) and the valid one asks
// (prompts.AskCode). The Wi-Fi multicast lock is held for the whole
// call. Blocks until the first exchange or the end of the
// window (indoor.SyncWindow), or the end of the confirmation; the
// caller runs it on its own goroutine.
func RunIndoorSync(ctx context.Context, st *appstate.State, netPassword string, prompts devicenet.IndoorPrompts) (devicenet.IndoorOutcome, error) {
	if err := acquireMulticast(); err != nil {
		client.Dbg("indoor: %v", err)
	}
	defer func() {
		if err := releaseMulticast(); err != nil {
			client.Dbg("indoor: %v", err)
		}
	}()
	prompts.OnSigned = func(labels []string) {
		st.AppendConsoleEvent(devicenet.SiblingsSignedLine(labels))
	}
	prompts.OnBacks = func(backs [][]byte) {
		if st.Device != nil {
			for _, id := range backs {
				st.Device.SiblingBack(id)
			}
			st.Device.Wake()
		}
	}
	outcome, err := devicenet.RunIndoorSync(ctx, st.Session, st.KsPath, st.Config, netPassword, prompts)
	if err == nil && outcome.Result == devicenet.IndoorConfirmedPeer && st.Device != nil {
		st.Device.Saved()
		st.Device.Wake()
	}
	return outcome, err
}

// SetDeviceLabel sets the name of THIS device (shown to the other devices
// of the same identity after an "indoor" sync).
func SetDeviceLabel(st *appstate.State, label string) error {
	return st.Session.SaveDeviceLabel(st.KsPath, label)
}
