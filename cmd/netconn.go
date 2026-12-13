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
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/client/tui"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/server"
	"neutrino/internal/shared"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
)

// deviceEvents are the channels and notices through which the device
// channel and the room server reach the interface; they outlive every
// connection and every identity of the process.
type deviceEvents struct {
	deviceNuke      chan struct{}
	remoteNukeAck   chan string
	alertClosed     chan string
	siblingDetached chan string
	confirmCode     chan tui.ConfirmCode
	selfConfirmed   chan struct{}
	confirmHint     chan string
	identityUpdated chan string
	rootAdopted     chan tui.RootRotationAdopted
	alertOpened     chan tui.AlertInfo
	siblingNotice   func(string)
}

// netConn is the network of the process: Tor or I2P, the hidden service
// of the open identity, its room server and the device channel. It
// starts when the user connects and stops on /net-disconnect; the
// interface keeps running without it.
type netConn struct {
	ksPath     string
	currentCfg func() config.Config
	srvCfg     server.ServerConfig
	events     chan tui.NetEvent
	dev        deviceEvents
	// override is the agent's transport, used in place of the saved
	// choice.
	override transport.Kind

	mu         sync.Mutex
	session    *keystore.UnlockedSlot
	connecting bool
	// quiet drops the Console lines while the identity is republished
	// after a swap: the carried Console already shows the address.
	quiet       bool
	eventsTaken bool
	kind        transport.Kind
	netName     string
	ctx         context.Context
	cancel      context.CancelFunc
	node        transport.Transport
	device      *devicenet.Channel
	deviceLn    net.Listener
	registry    *server.RoomRegistry
	attach      *tui.NetAttach
	duressUp    chan struct{}
	adoptRoot   *atomic.Pointer[func(keystore.RootRotation) error]
}

// Events is the event channel of an interface about to run: the first
// run takes the lines written before it, every later run a new channel,
// so a reader left by the previous run never takes an event of the next.
func (n *netConn) Events() <-chan tui.NetEvent {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.eventsTaken {
		n.events = make(chan tui.NetEvent, 64)
	}
	n.eventsTaken = true
	return n.events
}

// line sends a Console line to the interface, unless quiet.
func (n *netConn) line(text string, kind client.ConsoleKind, addr string) {
	n.mu.Lock()
	ch, quiet := n.events, n.quiet
	n.mu.Unlock()
	if quiet {
		return
	}
	select {
	case ch <- tui.NetEvent{Line: strings.TrimSpace(text), LineKind: kind, LineAddr: addr}:
	default:
	}
}

// send delivers an event the interface must not miss.
func (n *netConn) send(ev tui.NetEvent) {
	n.mu.Lock()
	ch := n.events
	n.mu.Unlock()
	ch <- ev
}

// kindNow is the transport chosen: the agent's, the running one, or the
// saved choice.
func (n *netConn) kindNow() transport.Kind {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.kindLocked()
}

func (n *netConn) kindLocked() transport.Kind {
	if n.node != nil {
		return n.kind
	}
	if n.override != "" {
		return n.override
	}
	if k, err := transport.ParseKind(n.currentCfg().Net); err == nil {
		return k
	}
	return transport.KindTor
}

// Dial is the dialer of the running network, nil while not connected.
func (n *netConn) Dial() devicenet.DialFunc {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.node == nil {
		return nil
	}
	return n.node.DialContext
}

// Device is the running device channel, nil while not connected or on
// the decoy identity.
func (n *netConn) Device() *devicenet.Channel {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.device
}

// Registry is the room registry of the running server, nil while not
// connected.
func (n *netConn) Registry() *server.RoomRegistry {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.registry
}

// ProxyAddr is the SOCKS address of the running network, "" while not
// connected (the rescue pod then starts its own node).
func (n *netConn) ProxyAddr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.node == nil {
		return ""
	}
	return n.node.ProxyAddr()
}

// Attached is the network as the interface sees it, nil while not
// connected.
func (n *netConn) Attached() *tui.NetAttach {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.attach
}

// PushGraphNews sends the news of the identity's graph to the contacts
// while connected; without network they leave at the next connection.
func (n *netConn) PushGraphNews(ks *keystore.Keystore) {
	n.mu.Lock()
	ctx, node := n.ctx, n.node
	n.mu.Unlock()
	if node == nil {
		return
	}
	devicenet.PushGraphNews(ctx, ks, node.DialContext, n.currentCfg().RevokeRetryLimitDuration())
}

// Connect starts the network with the saved choice and attaches it to
// the interface; progress and errors go to the Console.
func (n *netConn) Connect() {
	n.mu.Lock()
	if n.node != nil || n.connecting {
		n.mu.Unlock()
		return
	}
	n.connecting = true
	n.mu.Unlock()
	attach, err := n.connect()
	n.mu.Lock()
	n.connecting = false
	n.mu.Unlock()
	if err != nil {
		n.send(tui.NetEvent{Err: err})
		return
	}
	n.send(tui.NetEvent{Attach: attach})
}

// connect starts the transport, then publishes the open identity.
func (n *netConn) connect() (*tui.NetAttach, error) {
	cfg := n.currentCfg()
	kind := n.kindNow()
	netName := netDisplayName(kind)
	ctx, cancel := context.WithCancel(context.Background())

	var bridgeCfg, bridgeFallbackCfg *tornode.BridgeConfig
	if kind == transport.KindTor && cfg.BridgesEnabled {
		bc, err := loadBridges(bridgesPath(n.ksPath))
		if err != nil {
			n.line(i18n.T("cli.warn_bridges_enabled_no_file", err), client.ConsoleNeutral, "")
		} else {
			filtered := filterBridgesByTransport(bc, cfg.BridgeDefault)
			if len(filtered.Lines) == 0 {
				n.line(i18n.T("cli.warn_no_bridges_for_transport", cfg.BridgeDefault), client.ConsoleNeutral, "")
			} else {
				bridgeCfg = filtered
			}
			if fb := filterBridgesByTransport(bc, cfg.BridgeFallback); len(fb.Lines) > 0 {
				bridgeFallbackCfg = fb
			}
		}
	}

	// The bootstrap gives up after 3 minutes without progress.
	kick := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		timer := time.NewTimer(3 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-kick:
				timer.Reset(3 * time.Minute)
				continue
			case <-timer.C:
			}
			cancel()
			return
		}
	}()
	kickBootstrap := func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}

	elapsed := shared.Now
	start := time.Now()
	if bridgeCfg != nil {
		n.line(i18n.T("cli.tor_bootstrap_bridge_start", elapsed()), client.ConsoleNeutral, "")
	} else {
		n.line(i18n.T("cli.net_bootstrap_start", elapsed(), netName), client.ConsoleNeutral, "")
	}
	lastStep := 0
	var active int32 = 1
	// While the percentage is still: one Console line when the stall
	// starts, with how long and when the automatic restart comes.
	stallShown := false
	stall := transport.NewStallWatch(transport.StallTimeout(kind, transport.StartConfig{Bridges: bridgeCfg, BridgesFallback: bridgeFallbackCfg}), func(stalled, left time.Duration) {
		switch {
		case stalled > 0 && !stallShown:
			stallShown = true
			n.line(i18n.T("cli.net_bootstrap_stall", int(stalled/time.Second), int(left/time.Second)), client.ConsoleNeutral, "")
		case stalled == 0:
			stallShown = false
		}
	})
	node, err := transport.Start(ctx, kind, transport.StartConfig{
		OnProgress: func(pct int) {
			if atomic.LoadInt32(&active) == 0 {
				return
			}
			stall.Progress(pct)
			kickBootstrap()
			// One line every 25%, the Console is not a progress bar.
			if step := pct / 25; step > lastStep && pct < 100 {
				lastStep = step
				n.line(i18n.T("cli.net_bootstrap_progress", elapsed(), netName, pct), client.ConsoleNeutral, "")
			}
		},
		Bridges:         bridgeCfg,
		BridgesFallback: bridgeFallbackCfg,
		OnBridgeFallback: func() {
			n.line(i18n.T("cli.tor_bridge_fallback_start", elapsed()), client.ConsoleNeutral, "")
			lastStep = 0
		},
		OnBootstrapRestart: func(stalledAt int) {
			kickBootstrap()
			stall.Restarted()
			n.line(i18n.T("cli.tor_bootstrap_stall_restart", elapsed(), stalledAt, fmtDuration(tornode.DefaultBootstrapStallTimeout)), client.ConsoleNeutral, "")
			lastStep = 0
		},
	})
	atomic.StoreInt32(&active, 0)
	stall.Stop()
	close(done)
	if err != nil {
		cancel()
		if bridgeCfg != nil && errors.Is(err, tornode.ErrBridgeBootstrapTimeout) {
			return nil, errors.New(i18n.T("cli.err_bridge_bootstrap_all_failed", netName))
		}
		if ctx.Err() != nil {
			return nil, errors.New(i18n.T("cli.err_net_timeout", netName))
		}
		return nil, errors.New(i18n.T("cli.err_net_start", netName, err))
	}
	n.line(i18n.T("cli.net_bootstrap_done", elapsed(), netName, fmtDuration(time.Since(start))), client.ConsoleNeutral, "")

	n.mu.Lock()
	n.ctx, n.cancel, n.node, n.kind, n.netName = ctx, cancel, node, kind, netName
	n.mu.Unlock()
	attach, err := n.publish()
	if err != nil {
		n.Disconnect()
		return nil, err
	}
	return attach, nil
}

// netDisplayName is how the interface names the transport.
func netDisplayName(kind transport.Kind) string {
	switch kind {
	case transport.KindTor:
		return "Tor"
	case transport.KindI2P:
		return "I2P"
	}
	return string(kind)
}

// publish publishes the open identity on the running network: its
// hidden service and room server, the device channel of the file, and
// the news waiting since the last connection.
func (n *netConn) publish() (*tui.NetAttach, error) {
	n.mu.Lock()
	session, ctx, node, kind, netName := n.session, n.ctx, n.node, n.kind, n.netName
	n.mu.Unlock()
	if node == nil {
		return nil, errNoDevice()
	}
	ks := session.Identity
	ks.SetNetKind(kind)
	elapsed := shared.Now

	phase2Start := time.Now()
	var ln net.Listener
	var myAddr, localAddr string
	var err error
	for attempt := 1; ; attempt++ {
		var svcKey transport.ServiceKey
		if svcKey, err = ks.ModelServiceKey(); err == nil {
			ln, myAddr, localAddr, err = node.AddHiddenService(ctx, svcKey)
		}
		if err == nil {
			break
		}
		if attempt >= 3 {
			return nil, errors.New(i18n.T("cli.err_hidden_service", err))
		}
		time.Sleep(2 * time.Second)
	}
	n.line(strings.TrimSpace(i18n.T("cli.hs_publishing", elapsed()))+i18n.T("cli.hs_published_done", fmtDuration(time.Since(phase2Start))), client.ConsoleNeutral, "")
	n.mu.Lock()
	if n.duressUp != nil {
		close(n.duressUp)
		n.duressUp = nil
	}
	n.mu.Unlock()

	// An identity opened after a device destroyed itself takes the
	// self-alerts (its revocation, or a removal request), then forgets
	// the devices that left the network; the news written while not
	// connected leave now.
	if _, err := session.ApplySelfAlerts(n.ksPath); err != nil {
		client.Dbg("self-alerts: %v", err)
	}
	if _, err := session.EndorseCodeConfirmed(n.ksPath); err != nil {
		client.Dbg("code confirmations: %v", err)
	}
	if err := session.ForgetDetachedDevices(n.ksPath); err != nil {
		client.Dbg("forget detached: %v", err)
	}
	devicenet.PushGraphNews(ctx, ks, node.DialContext, n.currentCfg().RevokeRetryLimitDuration())

	n.mu.Lock()
	needDevice := n.deviceLn == nil
	n.mu.Unlock()
	if needDevice {
		if d, ok := session.Devices(); ok {
			n.startDevice(ctx, node, kind, session, d.DevicePrivKey())
		}
	}

	hsReady := i18n.T("cli.hs_ready", elapsed(), myAddr, fmtDuration(0))
	n.line(hsReady, client.ConsoleOwnAddress, myAddr)

	deviceKeys := keystore.DeviceKeys{KS: ks, OnChanged: func() { go func() { _ = session.SaveSlot(n.ksPath) }() },
		OnToConfirm: func(t keystore.KnockTarget) {
			devicenet.AnswerToConfirm(ctx, node.DialContext, t, n.currentCfg().RevokeRetryLimitDuration())
		}}
	server.SetDebug(func(msg string) { client.Dbg("%s", msg) })
	registry := server.NewRoomRegistry()
	knockCh := make(chan shared.KnockPayload, 16)
	go func() {
		if err := server.RunOnListener(ctx, ln, registry, deviceKeys, knockCh, n.srvCfg); err != nil && ctx.Err() == nil {
			n.line(i18n.T("cli.err_server", err), client.ConsoleNeutral, "")
		}
	}()

	adoptRootFn := func(r keystore.RootRotation) error {
		if err := ks.AdoptRootRotation(r); err != nil {
			return err
		}
		if err := session.SaveSlot(n.ksPath); err != nil {
			return err
		}
		select {
		case n.dev.rootAdopted <- tui.RootRotationAdopted{IdentityPub: ks.IdentityPubKey(), MLKEMPub: ks.MLKEMPubBytes(), MLDSAPub: ks.MLDSAPubBytes(), Addr: myAddr}:
		default:
		}
		return nil
	}
	n.adoptRoot.Store(&adoptRootFn)

	lhost, lport, err := net.SplitHostPort(localAddr)
	if err != nil {
		return nil, errors.New(i18n.T("cli.err_invalid_local_addr", err))
	}
	portNum, _ := strconv.Atoi(lport)

	attach := &tui.NetAttach{
		NetworkName:    netName,
		DialTor:        node.DialContext,
		CheckCircuits:  node.HasCircuits,
		CheckHS:        node.HSHealthy,
		RestartNetwork: restartNetworkFn(ctx, node, kind),
		HSPublished:    true,
		IsolatedDialer: func(ctx context.Context, token string) func(context.Context, string, string) (net.Conn, error) {
			dialFn, err := node.DialerForToken(ctx, token)
			if err != nil {
				return node.DialContext
			}
			return dialFn
		},
		KnockCh:   knockCh,
		TorLogCh:  node.LogCh(),
		MyAddr:    myAddr,
		LocalHost: lhost,
		LocalPort: portNum,
		AddRoom: func(roomID string, label string, identityPub ed25519.PublicKey) {
			registry.AddMember(roomID, identityPub, label)
		},
		BanMember: func(roomID string, identityPub []byte, userID string) bool {
			registry.RemoveMember(roomID, identityPub)
			return registry.KickMember(roomID, userID)
		},
		ServerQueued: registry.QueuedForLive,
	}
	n.mu.Lock()
	n.registry, n.attach = registry, attach
	n.mu.Unlock()
	return attach, nil
}

// startDevice publishes the device hidden service of the file and starts
// the device channel.
func (n *netConn) startDevice(ctx context.Context, node transport.Transport, kind transport.Kind, session *keystore.UnlockedSlot, priv ed25519.PrivateKey) {
	ev := n.dev
	addressFromPub := func(pub ed25519.PublicKey) string { return addressFromPubForNet(kind, pub) }
	publish := func(pctx context.Context, priv ed25519.PrivateKey) (net.Listener, devicenet.DialFunc) {
		return devicenet.PublishInBackground(pctx, func(pctx context.Context) (net.Listener, devicenet.DialFunc, error) {
			ln, _, _, dial, err := node.AddIsolatedHiddenService(pctx, transport.DerivedServiceKey(priv))
			return ln, dial, err
		}, func(err error) { ev.siblingNotice(i18n.T("cli.err_device_service", err)) })
	}
	ln, dial := publish(ctx, priv)
	device := &devicenet.Channel{Session: session, KsPath: n.ksPath, Dial: dial, Publish: publish, AddressFromPub: addressFromPub, ServiceAddress: func(pub ed25519.PublicKey, x []byte) string {
		return transport.AddressOf(kind, pub, x)
	}}
	device.AdoptRoot = func(r keystore.RootRotation) error {
		f := n.adoptRoot.Load()
		if f == nil {
			return errors.New(i18n.T("keystore.err_root_publish_unavailable"))
		}
		return (*f)(r)
	}
	device.OnNuke = func() {
		select {
		case ev.deviceNuke <- struct{}{}:
		default:
		}
	}
	device.OnNukeAck = func(label string) {
		select {
		case ev.remoteNukeAck <- label:
		default:
		}
	}
	device.OnAlertClosed = func(label string) {
		select {
		case ev.alertClosed <- label:
		default:
		}
	}
	device.DetachAfter = func() time.Duration { return n.currentCfg().SiblingDetachAfterDuration() }
	device.OnSilent = func(label string, since time.Time) { ev.siblingNotice(devicenet.SilentLine(label, since)) }
	device.OnBack = func(label string) { ev.siblingNotice(devicenet.BackLine(label)) }
	device.OnSiblingJoined = func(j keystore.SiblingJoin) { ev.siblingNotice(devicenet.SiblingJoinedLine(j)) }
	device.OnSiblingsSigned = func(labels []string) { ev.siblingNotice(devicenet.SiblingsSignedLine(labels)) }
	device.OnConfirmCode = func(from, code string) {
		select {
		case ev.confirmCode <- tui.ConfirmCode{From: from, Code: code}:
		default:
		}
	}
	device.OnSelfConfirmed = func() {
		select {
		case ev.selfConfirmed <- struct{}{}:
		default:
		}
	}
	device.OnConfirmHint = func(label string) {
		select {
		case ev.confirmHint <- label:
		default:
		}
	}
	device.OnOwnGraphChanged = func() {
		n.mu.Lock()
		s := n.session
		n.mu.Unlock()
		n.PushGraphNews(s.Identity)
	}
	device.OnDetached = func(line string) {
		select {
		case ev.siblingDetached <- line:
		default:
		}
	}
	device.UpdateState = func() ([]byte, bool) {
		data, err := devicenet.IdentityUpdateData(session)
		return data, err == nil
	}
	device.UpdateExpiry = func() time.Duration { return n.currentCfg().SiblingUpdateExpiryDuration() }
	device.UpdateEnvelopes = func() int { return n.currentCfg().SiblingUpdateEnvelopesOrDefault() }
	device.OnEnvelopesShort = func(recipients, envelopes int) {
		ev.siblingNotice(devicenet.EnvelopesShortLine(recipients, envelopes))
	}
	device.ApplyUpdates = func(ups []keystore.Update) {
		devicenet.ApplyIdentityUpdates(ctx, session, n.ksPath, n.currentCfg(), ups, node.DialContext, n.currentCfg().KnockHttpTimeoutDuration(), func(line string) {
			select {
			case ev.identityUpdated <- line:
			default:
			}
		})
	}
	device.OnAlertOpened = func(targetID []byte) {
		info, ok := devicenet.AlertInfoFor(session, targetID)
		if !ok {
			return
		}
		select {
		case ev.alertOpened <- info:
		default:
		}
	}
	device.Introduce = func(id []byte) {
		devicenet.IntroduceToSibling(ctx, session, node.DialContext, id, n.currentCfg().KnockHttpTimeoutDuration())
	}
	device.Start(ctx, ln, func() time.Duration { return n.currentCfg().SiblingHeartbeatIntervalDuration() })
	n.mu.Lock()
	n.device, n.deviceLn = device, ln
	n.mu.Unlock()
}

// Disconnect stops the network: room server, device channel, hidden
// services and Tor/I2P. The interface goes on without network.
func (n *netConn) Disconnect() {
	n.mu.Lock()
	cancel, node := n.cancel, n.node
	n.ctx, n.cancel, n.node = nil, nil, nil
	n.device, n.deviceLn, n.registry, n.attach = nil, nil, nil, nil
	n.adoptRoot.Store(nil)
	n.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if node != nil {
		node.Close()
	}
}

// SwapIdentity moves the network to the identity promoted by a trigger:
// the device channel is withdrawn once the new identity is up, and while
// connected the new identity is published before the interface runs
// again, so the Console shows its address in place of the old one.
func (n *netConn) SwapIdentity(promoted *keystore.UnlockedSlot) {
	n.mu.Lock()
	n.session = promoted
	if n.deviceLn != nil {
		up := make(chan struct{})
		n.duressUp = up
		go n.device.WithdrawWhenUp(up)
		n.device, n.deviceLn = nil, nil
	}
	connected := n.node != nil
	n.attach, n.registry = nil, nil
	n.quiet = true
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.quiet = false
		n.mu.Unlock()
	}()
	if !connected {
		return
	}
	if _, err := n.publish(); err != nil {
		client.Dbg("swap: publish: %v", err)
		n.Disconnect()
	}
}

// newNetConn builds the network of the process for session, not
// connected.
func newNetConn(session *keystore.UnlockedSlot, ksPath string, currentCfg func() config.Config, srvCfg server.ServerConfig, dev deviceEvents, override transport.Kind) *netConn {
	return &netConn{
		ksPath:     ksPath,
		currentCfg: currentCfg,
		srvCfg:     srvCfg,
		events:     make(chan tui.NetEvent, 64),
		dev:        dev,
		override:   override,
		session:    session,
		adoptRoot:  new(atomic.Pointer[func(keystore.RootRotation) error]),
	}
}

// errNoDevice is returned by device-channel actions while the channel is
// not running.
func errNoDevice() error {
	return fmt.Errorf("%s", i18n.T("tui.err_not_connected"))
}
