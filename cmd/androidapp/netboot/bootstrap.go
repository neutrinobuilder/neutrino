// Package netboot starts the real transport network (Tor or I2P) and the
// local WS server in the application path: the sequence of
// cmd/main.go:runMain (network bootstrap, hidden service, multi-room server),
// callable from a Fyne screen instead of a linear CLI flow.
package netboot

import (
	"context"
	"fmt"
	"net"
	"neutrino/internal/keystore"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/androidfs"
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/server"
	"neutrino/internal/shared"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
)

// fmtDuration mirrors cmd/main.go:fmtDuration: the same format ("0s",
// "8s", "1m 5s") used by the three phase lines written to Console below,
// so the text matches the desktop's byte for byte.
func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	m := int(d.Minutes())
	s := int(d.Seconds()) % 60
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

// Start starts the chosen transport network (Tor or I2P, see kind below),
// publishes the local identity's hidden service/destination and starts
// the local WS server (RunOnListener): the same sequence as
// cmd/main.go:runMain, and the SAME behavior: it proceeds right after
// transport.Start returns, without waiting for anything else. Updates
// st.Transport/Registry/KnockCh/MyAddr/LocalHost/LocalPort on completion.
// onProgress receives the bootstrap percentage (0-100).
//
// No wait beyond transport.Start's return: for I2P, Node.HasCircuits
// (internal/transport/i2p.go) only reflects whether a local SAM session
// has already been created (hostSess/cliSess), and the ONLY thing that
// creates one is AddHiddenService, called a bit further below: waiting
// for that condition here would always time out, since no other code can
// satisfy it before this function proceeds. transport.Start (for Tor,
// StartTor/bine; for I2P, i2pnode.StartI2p/waiting for the SAM bridge's
// readiness) is already the only wait needed.
//
// ctx MUST be long-lived (st.Ctx, never a context.WithTimeout scoped to
// bootstrap alone): both the Tor/i2pd process itself (exec.CommandContext:
// cancelling ctx terminates it) and the local WS server
// (server.RunOnListener reacts to ctx.Done() by shutting down) live inside
// it for the whole life of the process. A short-lived context would cancel
// and shut down the server right after entering the shell.
//
// onStall, if non-nil, receives what transport.StallWatch reports while
// the percentage is still (time stalled, time left to the automatic
// restart; 0, 0 to clear it).
func Start(ctx context.Context, a fyne.App, st *appstate.State, onProgress func(pct int), onStall func(stalled, left time.Duration)) error {
	// Forwards internal/server's internal diagnostics (knock tag filter and
	// opening outcomes, see internal/server/debug.go) to the
	// same sink already activated by st.SetDebugEnabled (Console, "[dbg]"
	// line): a single debug mechanism for the user, not two. client.Dbg is
	// already a no-op when debug isn't active: no cost to wiring it up
	// unconditionally here, the same treatment as cmd/main.go:runMain.
	server.SetDebug(func(msg string) { client.Dbg("%s", msg) })

	// The three phase lines written to Console below use the SAME "cli.*"
	// i18n keys and the same elapsed()/fmtDuration as cmd/main.go:runMain,
	// not a rewritten equivalent, to guarantee text identical to desktop's.
	elapsed := shared.Now
	phase1Start := time.Now()

	// Settings already loaded from the keystore's encrypted settings
	// section at unlock (LoadSettings), applied before any goroutine below
	// reads them.
	cfg := st.Config

	kind := NetKind(st.Config)

	// Tor bridges: bridges_enabled/bridge_default/bridge_fallback are
	// loaded into cfg and passed to transport.StartConfig: the startup
	// mechanism with bridges is shared with desktop
	// (internal/transport, internal/tornode). Silent if the tor_bridges
	// file doesn't exist yet (no bridges, not a fatal error), applicable
	// only to Tor (bridges are a Tor concept, no effect for I2P).
	var bridgeCfg, bridgeFallbackCfg *tornode.BridgeConfig
	if kind == transport.KindTor && cfg.BridgesEnabled {
		if bridgesPath, perr := androidfs.BridgesPath(a); perr == nil {
			if bc, berr := tornode.LoadBridgeFile(bridgesPath); berr == nil {
				if filtered := tornode.FilterBridgesByTransport(bc, cfg.BridgeDefault); len(filtered.Lines) > 0 {
					bridgeCfg = filtered
				}
				if fb := tornode.FilterBridgesByTransport(bc, cfg.BridgeFallback); len(fb.Lines) > 0 {
					bridgeFallbackCfg = fb
				}
			}
		}
	}
	startCfg := transport.StartConfig{
		Bridges:         bridgeCfg,
		BridgesFallback: bridgeFallbackCfg,
	}
	stall := transport.NewStallWatch(transport.StallTimeout(kind, startCfg), func(stalled, left time.Duration) {
		if onStall != nil {
			onStall(stalled, left)
		}
	})
	startCfg.OnProgress = func(pct int) {
		stall.Progress(pct)
		if onProgress != nil {
			onProgress(pct)
		}
	}
	startCfg.OnBootstrapRestart = func(stalledAt int) {
		stall.Restarted()
		st.AppendConsoleNeutral(strings.TrimSpace(i18n.T("cli.tor_bootstrap_stall_restart", elapsed(), stalledAt, fmtDuration(tornode.DefaultBootstrapStallTimeout))))
	}
	node, err := transport.Start(ctx, kind, startCfg)
	stall.Stop()
	if err != nil {
		return fmt.Errorf("network start: %w", err)
	}
	if kind == transport.KindI2P {
		st.NetworkName = "I2P"
	} else {
		st.NetworkName = "Tor"
	}
	go func() {
		for line := range node.LogCh() {
			st.AppendNetworkLog(line)
		}
	}()

	st.AppendConsoleNeutral(strings.TrimSpace(i18n.T("cli.net_bootstrap_done", elapsed(), st.NetworkName, fmtDuration(time.Since(phase1Start)))))

	st.Transport = node
	st.Device = nil
	if err := publishIdentity(ctx, st, cfg, false); err != nil {
		node.Close()
		return err
	}

	// A single cycle for the whole session (never one per visit) that
	// keeps st.TorOut()/st.TorIn() updated IN THE BACKGROUND, with
	// retries, rather than each screen re-reading
	// Transport.HasCircuits() on the fly (a single instantaneous query to
	// the control port, prone to intermittent false negatives: Tor closes
	// idle generic circuits, "no circuit right now" doesn't mean "Tor
	// isn't working"). See security.RunTorHealthLoop.
	go security.RunTorHealthLoop(ctx, st)
	go security.RunSelfProbeLoop(ctx, st)
	go security.RunWarmupLoop(ctx, st)
	return nil
}

// Republish publishes the session identity on the network already
// running (st.Transport, st.Ctx), after the session switched identity
// (the decoy promoted by a nuke trigger): a new hidden service, server,
// knock forwarder and probe cycle for it. The previous identity's
// knock forwarder and probe cycle stop; its hidden service and server
// are left running, never torn down, so no address visibly goes dark.
func Republish(st *appstate.State) error {
	if st.ServiceCancel != nil {
		st.ServiceCancel()
	}
	if err := publishIdentity(st.Ctx, st, st.Config, true); err != nil {
		return err
	}
	st.SwapConsole(st.MyAddr)
	return nil
}

// publishIdentity publishes st.KS on st.Transport and starts what serves
// it: the hidden service and the local WS server live in ctx (the
// network's lifetime), the knock forwarder and the probe cycle in a
// child context stopped by st.ServiceCancel.
//
// quiet (a swap to the decoy identity with the app running) writes
// nothing to the Console: the Console must look as if the decoy had been
// running from the start, see appstate.State.SwapConsole.
func publishIdentity(ctx context.Context, st *appstate.State, cfg config.Config, quiet bool) error {
	node := st.Transport
	elapsed := shared.Now
	svcCtx, svcCancel := context.WithCancel(ctx)
	st.ServiceCtx, st.ServiceCancel = svcCtx, svcCancel

	phase2Start := time.Now()
	if !quiet {
		st.AppendConsoleNeutral(i18n.T("cli.hs_publishing", elapsed()))
	}
	var ln net.Listener
	var myAddr, localAddr string
	var err error
	st.KS.SetNetKind(st.NetKind())
	for attempt := 1; ; attempt++ {
		var svcKey transport.ServiceKey
		if svcKey, err = st.KS.ModelServiceKey(); err == nil {
			ln, myAddr, localAddr, err = node.AddHiddenService(ctx, svcKey)
		}
		if err == nil {
			break
		}
		if attempt >= 3 {
			svcCancel()
			return fmt.Errorf("hidden service publication: %w", err)
		}
		time.Sleep(2 * time.Second)
	}
	if !quiet {
		st.AppendConsoleNeutral(strings.TrimSpace(i18n.T("cli.hs_publishing", elapsed())) + i18n.T("cli.hs_published_done", fmtDuration(time.Since(phase2Start))))
		phase3Start := time.Now()
		st.AppendConsoleOwnAddress(strings.TrimSpace(i18n.T("cli.hs_ready", elapsed(), myAddr, fmtDuration(time.Since(phase3Start)))), myAddr)
	}

	// Server multi-room.
	registry := server.NewRoomRegistry()
	knockCh := make(chan shared.KnockPayload, 16)

	lhost, lport, err := net.SplitHostPort(localAddr)
	if err != nil {
		svcCancel()
		return fmt.Errorf("invalid local address: %w", err)
	}
	portNum, _ := strconv.Atoi(lport)

	// Every shared field is assigned BEFORE starting any goroutine that reads
	// it (knock forwarder, probe cycle): otherwise a knock or probe could
	// arrive before st.Transport/MyAddr are ready.
	st.Registry = registry
	st.KnockCh = knockCh
	st.MyAddr = myAddr
	// Published: AddHiddenService returns once the descriptor is up, as
	// HSPublished on desktop; the health loop keeps it from here on.
	st.SetHSUp(true)
	st.LocalHost = lhost
	st.LocalPort = portNum

	// knockOpener opens the knocks this device receives for the identity,
	// and saves when a knock changed it.
	knockOpener := keystore.DeviceKeys{KS: st.KS, OnChanged: func() { go func() { _ = st.SaveKS() }() },
		OnToConfirm: func(t keystore.KnockTarget) {
			if st.Transport != nil {
				devicenet.AnswerToConfirm(ctx, st.Transport.DialContext, t, st.Config.RevokeRetryLimitDuration())
			}
		}}
	st.KS.OnContactToConfirm = func(name string, _ []byte) {
		st.AppendConsoleEvent(devicenet.ContactToConfirmLine(name))
	}
	st.KS.OnClockSuspect = func(minutes int64) { st.AppendConsoleError(keystore.ClockSuspectLine(minutes)) }
	currentCfg := server.ServerConfig{
		Silenced:        st.NewListenerSilence().Load,
		PingInterval:    cfg.PingDuration(),
		CleanupInterval: cfg.CleanupDuration(),
	}
	go func() {
		_ = server.RunOnListener(ctx, ln, registry, knockOpener, knockCh, currentCfg)
	}()

	// PublishRootHiddenService: root IdentityKey rotation with continuity,
	// as cmd/main.go:publishRootHiddenService.
	st.PublishRootHiddenService = func() (string, error) {
		// The identity's address is this device's own, which a rotation
		// of the identity key leaves as it is.
		return myAddr, nil
	}

	// SetProbeNow: a queued invite (appstate.State.QueuePendingInvite)
	// triggers a probe cycle immediately, instead of
	// waiting up to a minute for RunProbeLoop's next round below.
	st.SetProbeNow(func() { security.Once(svcCtx, st) })

	// No "old" hidden service recovery here: RotateTransportKey (per-
	// contact keys) leaves no "old" key/vault for the TRANSPORT key: the
	// rotation is a plain regeneration with no continuity period (see
	// keystore.RotateTransportKey).

	// A forwarder independent of the active screen: an invite can arrive
	// while the user isn't on a room screen (see appstate.State, knockMu).
	// security.Dispatch routes by Type: only a real room invite (Type=="")
	// reaches AddPendingKnock, the others
	// (probe_ping/probe_ack/self_probe/...) are handled internally,
	// never shown as an "incoming invite". st.SetOnKnock (registered by
	// screens.BuildShell, alive for the whole session) shows the
	// Accept/Ignore popup, see screens/inviteinbox.go.
	go func() {
		// select on ctx.Done(), not a plain "for k := range knockCh":
		// knockCh is never closed anywhere in the repo, so a plain "for
		// range" never exits on its own. netboot.Start can be called more
		// than once in the same process (every /quit + new unlock cycle
		// creates a new knockCh), without this select, the previous
		// session's forwarder would stay blocked forever reading from a
		// now-abandoned channel, a leaked goroutine on every internal
		// restart. The same pattern already used by
		// RunProbeLoop/RunTorHealthLoop above.
		for {
			select {
			case <-svcCtx.Done():
				return
			case k, ok := <-knockCh:
				if !ok {
					return
				}
				if security.Dispatch(svcCtx, st, k) {
					st.AddPendingKnock(k)
				}
			}
		}
	}()
	// Opening a real identity takes the self-alerts (a revocation, or a
	// removal request), forgets the devices that left the network, and
	// starts the sibling network on the device hidden service.
	if changed, err := st.Session.ApplySelfAlerts(st.KsPath); err != nil {
		client.Dbg("self-alerts: %v", err)
	} else if changed && st.Transport != nil {
		devicenet.PushGraphNews(ctx, st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
	}
	// The siblings confirmed with their code while this identity was
	// closed get its confirmation now.
	if changed, err := st.Session.EndorseCodeConfirmed(st.KsPath); err != nil {
		client.Dbg("code confirmations: %v", err)
	} else if changed && st.Transport != nil {
		devicenet.PushGraphNews(ctx, st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
	}
	if err := st.Session.ForgetDetachedDevices(st.KsPath); err != nil {
		client.Dbg("forget detached: %v", err)
	}
	startDeviceChannel(ctx, st)

	// Periodic reachability/probe_ping cycle toward contacts
	// (equivalent to tickActive+cmdActiveSilent on desktop): runs for the
	// whole life of the process, the same ctx as the local server.
	go security.RunProbeLoop(svcCtx, st)

	return nil
}

// Stop ends the network of the session: every open room is closed, then
// the device channel, the identity's services and Tor/I2P stop, and the
// fields of the running network are cleared. It returns the groupIDs of
// the rooms closed, for the interface to drop their buttons. The
// interface keeps running without network.
func Stop(st *appstate.State) []string {
	var closed []string
	for _, room := range st.OpenRooms() {
		if room.Cli != nil {
			room.Cli.GracefulClose()
		}
		if room.Cancel != nil {
			room.Cancel()
		}
		closed = append(closed, room.GroupID)
	}
	st.ClearOpenRooms()
	if st.Device != nil {
		st.Device.Stop()
		st.Device = nil
	}
	if st.ServiceCancel != nil {
		st.ServiceCancel()
	}
	if st.NetCancel != nil {
		st.NetCancel()
		st.NetCancel = nil
	}
	if st.Transport != nil {
		st.Transport.Close()
	}
	st.Transport, st.Registry, st.KnockCh = nil, nil, nil
	st.MyAddr, st.LocalHost, st.LocalPort = "", "", 0
	st.PublishRootHiddenService = nil
	st.SetHSUp(false)
	st.SetTorOut(false)
	return closed
}
