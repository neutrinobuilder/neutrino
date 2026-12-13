// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"neutrino/internal/keystore"
	"neutrino/internal/podrevoke"
	"neutrino/internal/transport"
)

// proxyProbeTimeout bounds the check that the inherited parent proxy
// still listens, made after a failed dial through it.
const proxyProbeTimeout = 2 * time.Second

// runPod is the pod's own entry point, reached only via self-exec with
// the hidden "__pod" subcommand (see spawnPod), never invoked directly
// by a user. Reads its snapshot EXCLUSIVELY from stdin (never argv/env),
// then retries the revoke toward every target until each one's node
// answers or the snapshot's retry limit ends, and the self-alert toward
// the siblings until the network threshold acknowledged it. Never
// touches any keystore file; the only private key it holds is the
// file-level device key of the self-alert, wiped once delivered.
//
// Stays silent on stdout/stderr by design, same anti-forensic principle
// as runNukeOverwriteInPlace: a pod that prints anything would be
// visible evidence on whatever's left of the screen/terminal at the
// moment it runs.
func runPod() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(0)
	}
	var snapshot keystore.PodSnapshot
	err = json.Unmarshal(data, &snapshot)
	clear(data)
	if err != nil {
		os.Exit(0)
	}
	deliverPodRevokes(snapshot)
	os.Exit(0)
}

// deliverPodRevokes delivers snapshot's revokes and self-alert within
// its retry limit, then closes the node the pod started on its own, if
// any.
func deliverPodRevokes(snapshot keystore.PodSnapshot) {
	if len(snapshot.Targets) == 0 && snapshot.SelfAlert == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), podrevoke.Limit(snapshot))
	defer cancel()
	d := newPodDialer(ctx, snapshot.ProxyAddr, snapshot.NetKind, transport.Start)
	defer d.close()
	var wg sync.WaitGroup
	if snapshot.SelfAlert != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			podrevoke.DeliverSelfAlert(ctx, d.DialContext, snapshot.SelfAlert)
		}()
	}
	podrevoke.Deliver(ctx, d.DialContext, snapshot.Targets)
	wg.Wait()
}

// podDialer routes the pod's connections through the parent's proxy
// (Tor's SOCKS5 for KindTor, i2pd's SAM bridge for KindI2P) while it
// still listens, and through a Tor/I2P node of the pod's own once it is
// gone (the parent quit or was killed) or when no proxy was inherited
// (e.g. duress at the login screen, before any network started). Never
// falls back to a direct, non-anonymized connection.
type podDialer struct {
	ctx       context.Context
	proxyAddr string
	netKind   transport.Kind
	start     func(ctx context.Context, kind transport.Kind, cfg transport.StartConfig) (transport.Transport, error)

	mu         sync.Mutex
	parent     podrevoke.DialFunc
	parentGone bool
	own        transport.Transport
}

// newPodDialer builds the dialer of a pod living as long as ctx; start
// boots its own node when needed.
func newPodDialer(ctx context.Context, proxyAddr string, netKind transport.Kind, start func(context.Context, transport.Kind, transport.StartConfig) (transport.Transport, error)) *podDialer {
	return &podDialer{ctx: ctx, proxyAddr: proxyAddr, netKind: netKind, start: start, parentGone: proxyAddr == ""}
}

// DialContext dials addr through the current route; a failure through
// the parent's proxy checks whether the proxy still listens, and if not
// moves every later dial to the pod's own node.
func (d *podDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dial, viaParent, err := d.route()
	if err != nil {
		return nil, err
	}
	conn, err := dial(ctx, network, addr)
	if err != nil && viaParent && !proxyListening(d.proxyAddr) {
		d.mu.Lock()
		d.parentGone = true
		d.parent = nil
		d.mu.Unlock()
	}
	return conn, err
}

// route is the dial function to use now and whether it goes through the
// parent's proxy; it boots the pod's own node on first need.
func (d *podDialer) route() (podrevoke.DialFunc, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.own != nil {
		return d.own.DialContext, false, nil
	}
	if !d.parentGone {
		if d.parent == nil {
			d.parent = parentDialer(d.ctx, d.proxyAddr, d.netKind)
		}
		if d.parent != nil {
			return d.parent, true, nil
		}
		d.parentGone = true
	}
	node, err := d.start(d.ctx, d.netKind, transport.StartConfig{})
	if err != nil {
		return nil, false, err
	}
	if node == nil {
		return nil, false, errors.New("no network")
	}
	d.own = node
	return node.DialContext, false, nil
}

// close stops the node the pod started on its own, if any.
func (d *podDialer) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.own != nil {
		_ = d.own.Close()
		d.own = nil
	}
}

// parentDialer dials through the parent's proxy at proxyAddr, nil if it
// cannot be set up.
func parentDialer(ctx context.Context, proxyAddr string, netKind transport.Kind) podrevoke.DialFunc {
	if netKind == transport.KindI2P {
		dial, err := transport.DialerSAM(ctx, proxyAddr)
		if err != nil {
			return nil
		}
		return dial
	}
	d, err := proxy.SOCKS5("tcp", proxyAddr, nil, proxy.Direct)
	if err != nil {
		return nil
	}
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.Dial(network, addr)
	}
}

// proxyListening reports whether something still accepts connections
// at the local proxy address addr.
func proxyListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, proxyProbeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
