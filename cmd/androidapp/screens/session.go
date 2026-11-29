package screens

import (
	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/internal/keystore"
)

// openSession makes u the session's unlocked slot, loads its settings
// from the keystore's encrypted settings section, routes a remote_nuke
// command from a sibling to NukeExpress and the device channel's alerts
// and detach questions to the interface.
func openSession(a fyne.App, st *appstate.State, u *keystore.UnlockedSlot) {
	st.SetSession(u)
	st.OnRemoteNuke = func() { NukeExpress(a, st, keystore.SelfReasonRemote) }
	installDeviceHooks(st)
	netboot.LoadSettings(st, a.Preferences().String("lang"))
}
