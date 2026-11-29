package security

import (
	"context"
	"errors"
	"net"

	"neutrino/androidapp/appstate"
	"neutrino/internal/keystore"
	"neutrino/internal/podrevoke"
)

// errNoNetwork is a dial attempted while the app has no network.
var errNoNetwork = errors.New("no network")

// RescuePodSnapshot assembles, before the overwrite, the revokes toward
// the contacts of st's open identity, whether siblings host it or not.
func RescuePodSnapshot(st *appstate.State) keystore.PodSnapshot {
	if st.KS == nil {
		return keystore.PodSnapshot{}
	}
	return keystore.BuildPodSnapshot([]*keystore.Keystore{st.KS}, "", "", st.Config.RevokeRetryLimitDuration())
}

// StartRescuePod delivers snap's revokes in the background through the
// app's network, whichever identity it runs with, retrying the contacts
// not yet reached until the snapshot's retry limit or the app's exit.
func StartRescuePod(st *appstate.State, snap keystore.PodSnapshot) {
	if len(snap.Targets) == 0 {
		return
	}
	go runRescuePod(st, snap)
}

// runRescuePod is StartRescuePod's body, returning the number of
// contacts reached.
func runRescuePod(st *appstate.State, snap keystore.PodSnapshot) int {
	ctx, cancel := context.WithTimeout(context.Background(), podrevoke.Limit(snap))
	defer cancel()
	return podrevoke.Deliver(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
		tr := st.Transport
		if tr == nil {
			return nil, errNoNetwork
		}
		return tr.DialContext(ctx, network, addr)
	}, snap.Targets)
}
