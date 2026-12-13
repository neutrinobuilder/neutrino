package security

import (
	"context"
	"errors"
	"net"
	"sync"

	"neutrino/androidapp/appstate"
	"neutrino/internal/client"
	"neutrino/internal/keystore"
	"neutrino/internal/podrevoke"
	"neutrino/internal/transport"
)

// errNoNetwork is a dial attempted while no network could be started.
var errNoNetwork = errors.New("no network")

// startPodNode starts the pod's own network when the app is not
// connected.
var startPodNode = transport.Start

// RescuePodSnapshot assembles, before the overwrite, the revokes toward
// the contacts of st's open identity, whether siblings host it or not.
func RescuePodSnapshot(st *appstate.State) keystore.PodSnapshot {
	if st.KS == nil {
		return keystore.PodSnapshot{}
	}
	kind, err := transport.ParseKind(st.Config.Net)
	if err != nil {
		kind = transport.KindTor
	}
	return keystore.BuildPodSnapshot([]*keystore.Keystore{st.KS}, "", kind, st.Config.RevokeRetryLimitDuration())
}

// StartRescuePod delivers snap's revokes and self-alert in the background through the
// app's network, whichever identity it runs with, or, while the app is
// not connected, through a network of its own on snap's transport,
// retrying the contacts not yet reached until the snapshot's retry limit
// or the app's exit.
// The returned channel is closed once the pod ends.
func StartRescuePod(st *appstate.State, snap keystore.PodSnapshot) <-chan struct{} {
	done := make(chan struct{})
	if len(snap.Targets) == 0 && snap.SelfAlert == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		runRescuePod(st, snap)
	}()
	return done
}

// runRescuePod is StartRescuePod's body, returning the number of
// contacts reached.
func runRescuePod(st *appstate.State, snap keystore.PodSnapshot) int {
	ctx, cancel := context.WithTimeout(context.Background(), podrevoke.Limit(snap))
	defer cancel()
	var ownMu sync.Mutex
	var own transport.Transport
	defer func() {
		ownMu.Lock()
		defer ownMu.Unlock()
		if own != nil {
			_ = own.Close()
		}
	}()
	dial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		if tr := st.Transport; tr != nil {
			return tr.DialContext(dctx, network, addr)
		}
		ownMu.Lock()
		if own == nil {
			node, err := startPodNode(ctx, snap.NetKind, transport.StartConfig{})
			if err != nil || node == nil {
				ownMu.Unlock()
				client.Dbg("pod: own %s network: %v", snap.NetKind, err)
				return nil, errNoNetwork
			}
			own = node
		}
		tr := own
		ownMu.Unlock()
		return tr.DialContext(dctx, network, addr)
	}
	var wg sync.WaitGroup
	if snap.SelfAlert != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			podrevoke.DeliverSelfAlert(ctx, dial, snap.SelfAlert)
		}()
	}
	n := podrevoke.Deliver(ctx, dial, snap.Targets)
	wg.Wait()
	return n
}
