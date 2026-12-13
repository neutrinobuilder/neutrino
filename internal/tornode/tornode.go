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

// Package tornode manages the Tor node embedded in the binary.
// On linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64 the tor binary is embedded
// directly (go:embed); on other platforms the system `tor` daemon is used
// as a fallback. On macOS the embedded tor also requires libevent.dylib alongside it
// (extracted and possibly ad-hoc signed at runtime, see extractBinary/adhocSignDarwin)
// it's not static like on linux/amd64 and linux/arm64 (e.g. Termux/Android), which
// instead must be recompiled with download_build_tor-core.sh.
//
// To update the embedded linux binary:
//
//	bash internal/tornode/download_build_tor-core.sh [arm64]   # linux: compiled static
//
// No go:generate directive here on purpose: the script targets a
// specific platform and must never be invoked automatically by a bare
// `go generate` on an unknown host.
package tornode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/process"
	"github.com/cretz/bine/tor"
	"github.com/cretz/bine/torutil"
	tored25519 "github.com/cretz/bine/torutil/ed25519"
	"golang.org/x/net/proxy"

	"neutrino/internal/androidnative"
	"neutrino/internal/i18n"
)

// Node manages the Tor process and the active hidden services. Restart
// replaces the process and keeps everything else: the onion services
// (same keys, same local listeners), the dialers handed out and the log
// channel.
type Node struct {
	t               *tor.Tor // nil while Restart replaces the process
	mu              sync.Mutex
	onions          []*onionListener
	cleanup         func()                 // removes the tor binary extracted into a temp dir (if embedded)
	ptc             *ptClient              // in-process pluggable transport (nil if no bridge)
	logCh           chan string            // Tor process log, one line per element
	dialer          *tor.Dialer            // shared generic dialer
	isolatedDialers map[string]*tor.Dialer // token → dialer with a dedicated circuit
	health          *torHealth             // the process's circuit and descriptor events
	stopEvents      func()                 // closes the event connection of the process

	// ctlMu serializes the requests on the control connection (t.Control
	// and the bine calls that use it): two concurrent requests on a
	// control.Conn deadlock, one holding the read lock while it waits
	// for the reply turn of the other. Taken after mu, never before.
	ctlMu sync.Mutex

	// ctx and bridges are those the process was started with, reused by
	// Restart; restartMu serializes restarts.
	ctx       context.Context
	bridges   *BridgeConfig
	restartMu sync.Mutex

	refetchMu sync.Mutex
	refetchAt map[string]time.Time    // onion address → last HSFETCH, see refetchAfterDialFailure
	closeAt   map[string]time.Time    // onion address + SOCKS username → last rendezvous close
	fetchDesc func(addr string) error // HSFETCH; nil = the control port, replaced in tests
	// closeRend closes the joined client rendezvous circuits to the onion
	// address opened with the SOCKS username, returning the closed
	// circuit IDs; nil = the control port, replaced in tests.
	closeRend func(onion, socksUser string) ([]string, error)
}

// LogCh returns the channel the Tor process's log lines are sent on.
// The channel is buffered (2000 elements); excess lines are silently discarded.
func (n *Node) LogCh() <-chan string {
	return n.logCh
}

// BridgeConfig configures the use of Tor bridges to bypass restrictive firewalls.
// Get updated bridges at: https://bridges.torproject.org (obfs4 type)
type BridgeConfig struct {
	// Lines contains the bridge lines, one per element.
	// obfs4 format: "obfs4 <ip>:<port> <fingerprint> cert=<cert> iat-mode=0"
	// plain format: "<ip>:<port> <fingerprint>"
	// The "Bridge " prefix is optional and stripped automatically.
	Lines []string
}

// agentLog and agentLogArgs are set only by SetAgentLog (agent mode, e2e
// tests): a copy of every Tor log line, and the extra Tor arguments that
// raise the log level of the onion service events. Both stay nil in the
// application.
var (
	agentLog     io.Writer
	agentLogArgs []string
)

// StartConfig is the optional configuration for StartTor/StartTorBridges.
type StartConfig struct {
	OnProgress func(int)     // called on every bootstrap advance (0-100); nil = silent
	Bridges    *BridgeConfig // nil = direct connection without bridges
	logCh      chan string   // log channel to write to; nil = a new one (Restart passes the node's)
}

// StartTor starts Tor with the full configuration, including optional
// bridge support, a single attempt, no retry: returns as soon as the
// Tor process authenticates the control port, not when bootstrap
// reaches 100% (see StartTorBridges for the wait-with-timeout and retry
// on a second bridge set). If cfg.Bridges is non-nil, the requested
// transports (obfs4/webtunnel, see ptTransports) are started in-process
// (ptclient.go) and Tor is configured to use them in "unmanaged" mode
// (ClientTransportPlugin ... socks5 <addr>), no separate lyrebird
// binary. The entire Tor process output (stdout+stderr) is redirected
// to node.LogCh() instead of os.Stdout/os.Stderr, so the terminal stays clean.
func StartTor(ctx context.Context, cfg StartConfig) (*Node, error) {
	logCh := cfg.logCh
	if logCh == nil {
		logCh = make(chan string, 2000)
	}
	tw := &torWriter{onProgress: cfg.OnProgress, ch: logCh, tee: agentLog}

	// Determine the tor binary path before creating the ProcessCreator.
	var exePath string
	var cleanup func()
	switch {
	case runtime.GOOS == "android":
		// The real binary (libtor.so, guardianproject/tor-android) isn't
		// go:embed, it arrives in the APK via jniLibs/<abi>/ and is
		// already executable (755) because it's extracted by the
		// PackageManager into nativeLibraryDir: no write, no chmod, no
		// cleanup to do here (stays nil).
		dir, _, err := androidnative.Resolve()
		if err != nil {
			return nil, errors.New(i18n.T("tornode.err_android_native_lib_dir", err))
		}
		path := filepath.Join(dir, "libtor.so")
		if _, err := os.Stat(path); err != nil {
			return nil, errors.New(i18n.T("tornode.err_android_tor_missing", err))
		}
		exePath = path
	case len(torBinary) > 0:
		path, cl, err := extractBinary()
		if err != nil {
			return nil, errors.New(i18n.T("tornode.err_extract_embedded", err))
		}
		exePath = path
		cleanup = cl
	default:
		exePath = "tor"
	}

	conf := &tor.StartConf{
		EnableNetwork:   true,
		NoHush:          true, // we want [notice] to parse "Bootstrapped X%"
		TempDataDirBase: os.TempDir(),
		// Custom ProcessCreator: redirects stdout/stderr to torWriter
		// instead of bine's default behavior (cmd.Stdout/Stderr = os.Stdout/Stderr).
		ProcessCreator: process.CmdCreatorFunc(func(pCtx context.Context, args ...string) (*exec.Cmd, error) {
			cmd := exec.CommandContext(pCtx, exePath, args...)
			cmd.Stdout = tw
			cmd.Stderr = tw
			bindToParent(cmd)
			return cmd, nil
		}),
	}

	var ptc *ptClient
	if cfg.Bridges != nil && len(cfg.Bridges.Lines) > 0 {
		pc, bridgeArgs, err := prepareBridgeArgs(cfg.Bridges)
		if err != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, errors.New(i18n.T("tornode.err_bridge_pt_start", err))
		}
		ptc = pc
		conf.ExtraArgs = bridgeArgs
	}
	conf.ExtraArgs = append(conf.ExtraArgs, agentLogArgs...)

	t, err := tor.Start(ctx, conf)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		if ptc != nil {
			ptc.Close()
		}
		hint := ""
		if len(torBinary) == 0 {
			hint = i18n.T("tornode.hint_install_tor")
		}
		return nil, errors.New(i18n.T("tornode.err_start", err, hint))
	}

	health := newTorHealth()
	stopEvents, err := watchEvents(t.ControlPort, health)
	if err != nil {
		select {
		case logCh <- "[neutrino] " + i18n.T("tornode.err_events", err):
		default:
		}
		stopEvents = func() {}
		health.noEvents = true
	}
	return &Node{t: t, cleanup: cleanup, ptc: ptc, logCh: logCh, health: health, stopEvents: stopEvents, ctx: ctx, bridges: cfg.Bridges}, nil
}

// proc returns the current Tor process, nil while Restart replaces it.
func (n *Node) proc() *tor.Tor {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.t
}

// DefaultBootstrapStallTimeout is how long the bootstrap percentage may
// stay unchanged before StartTorReady restarts Tor. A guard that accepts
// directory requests and never answers them stalls the bootstrap for the
// whole life of the process (Tor keeps assigning it requests, each
// abandoned after a timeout); a new process with a new temporary data
// directory samples new guards.
const DefaultBootstrapStallTimeout = 90 * time.Second

// startAttempt and closeAttempt are StartTor and Node.Close, replaced
// in tests of StartTorReady.
var (
	startAttempt = StartTor
	closeAttempt = func(n *Node) { n.Close() }
)

// StartTorReady starts Tor and returns once the bootstrap reaches 100%,
// unlike StartTor, which returns as soon as the control port is
// authenticated. If the percentage does not change for stall, the
// process is closed and a new one started from scratch; onRestart, if
// non-nil, is called with the stalled percentage before each restart.
// cfg.OnProgress sees the percentages of every attempt, the restarted
// one starting again from 0. Returns only on 100% or on ctx's end.
func StartTorReady(ctx context.Context, cfg StartConfig, stall time.Duration, onRestart func(stalledAt int)) (*Node, error) {
	if stall <= 0 {
		stall = DefaultBootstrapStallTimeout
	}
	for {
		progress := make(chan int, 1)
		attemptCfg := cfg
		attemptCfg.OnProgress = func(pct int) {
			if cfg.OnProgress != nil {
				cfg.OnProgress(pct)
			}
			select {
			case <-progress:
			default:
			}
			progress <- pct
		}
		node, err := startAttempt(ctx, attemptCfg)
		if err != nil {
			return nil, err
		}
		last := 0
		timer := time.NewTimer(stall)
	wait:
		for {
			select {
			case pct := <-progress:
				if pct >= 100 {
					timer.Stop()
					return node, nil
				}
				if pct != last {
					last = pct
					timer.Reset(stall)
				}
			case <-timer.C:
				break wait
			case <-ctx.Done():
				timer.Stop()
				closeAttempt(node)
				return nil, ctx.Err()
			}
		}
		closeAttempt(node)
		if onRestart != nil {
			onRestart(last)
		}
	}
}

// DefaultBridgeBootstrapTimeout is how long to wait for bootstrap with a
// given bridge set to reach 100% before considering it failed and
// moving to the next set (StartTorBridges). An obfs4/webtunnel bridge
// blocked by the censor or expired never produces an explicit error
// from StartTor/tor.Start, the bootstrap simply never advances past a
// certain percentage (often 0-10%), so it must be detected by timeout,
// not by error. The value is more permissive than a plain direct
// bootstrap (inherently slower with a pluggable transport in the middle).
const DefaultBridgeBootstrapTimeout = 90 * time.Second

// StartTorBridges starts Tor using the primary bridges first; if
// bootstrap doesn't reach 100% within timeout, it closes that attempt
// and retries with fallback (if non-nil and non-empty). If the fallback
// attempt also fails (or there's no fallback), it returns the last
// attempt's error, ErrBridgeBootstrapTimeout if the timeout expired,
// StartTor's error otherwise. cfg.OnProgress, if present, is still
// invoked for every advance of BOTH attempts (the user sees the
// percentage even of an attempt later discarded); cfg.Bridges is
// ignored, bridges are given explicitly via primary/fallback, one
// attempt at a time. onFallback, if non-nil, is called once right
// before starting the fallback attempt, lets the caller notify the
// user (otherwise the bootstrap percentage would seem to reset/stall
// without explanation, being a brand-new Tor process restarting from 0%).
func StartTorBridges(ctx context.Context, cfg StartConfig, primary, fallback *BridgeConfig, timeout time.Duration, onFallback func()) (*Node, error) {
	node, err := startAndAwaitBootstrap(ctx, cfg, primary, timeout)
	if err == nil {
		return node, nil
	}
	if fallback == nil || len(fallback.Lines) == 0 {
		return nil, err
	}
	if onFallback != nil {
		onFallback()
	}
	return startAndAwaitBootstrap(ctx, cfg, fallback, timeout)
}

// ErrBridgeBootstrapTimeout indicates that bootstrap with a bridge set
// didn't reach 100% within the given timeout, not a Start error (the
// Tor process started and was closed here), but a stall.
var ErrBridgeBootstrapTimeout = errors.New("bridge bootstrap timeout")

// startAndAwaitBootstrap makes a single StartTor attempt with bridges
// set and waits (with a timeout) for OnProgress to signal 100, unlike
// StartTor alone, which returns as soon as the process authenticates
// the control port, well before bootstrap is actually complete.
func startAndAwaitBootstrap(ctx context.Context, cfg StartConfig, bridges *BridgeConfig, timeout time.Duration) (*Node, error) {
	reached100 := make(chan struct{})
	var once sync.Once
	userOnProgress := cfg.OnProgress
	attemptCfg := cfg
	attemptCfg.Bridges = bridges
	attemptCfg.OnProgress = func(pct int) {
		if userOnProgress != nil {
			userOnProgress(pct)
		}
		if pct >= 100 {
			once.Do(func() { close(reached100) })
		}
	}
	node, err := StartTor(ctx, attemptCfg)
	if err != nil {
		return nil, err
	}
	select {
	case <-reached100:
		return node, nil
	case <-time.After(timeout):
		node.Close()
		return nil, ErrBridgeBootstrapTimeout
	case <-ctx.Done():
		node.Close()
		return nil, ctx.Err()
	}
}

// prepareBridgeArgs builds the ExtraArgs for Tor with the given
// bridges. For each distinct pluggable transport name found in the
// bridge lines (e.g. "obfs4", "webtunnel", never a single hardcoded
// name: a bridge_fallback of a different type than bridge_default works
// correctly) it starts the transport in-process (ptclient.go) and adds
// the corresponding "ClientTransportPlugin <name> socks5 <addr>" line.
// Returns the *ptClient used (nil if no pluggable transport is needed)
// so the caller can close it together with the Node.
func prepareBridgeArgs(bc *BridgeConfig) (pc *ptClient, args []string, err error) {
	args = []string{"--UseBridges", "1"}

	ptNames := map[string]bool{}
	for _, line := range bc.Lines {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "Bridge "), "bridge "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		args = append(args, "--Bridge", line)
		// If the first field isn't an IP:port, it's a transport name (e.g. "obfs4")
		if first := strings.Fields(line)[0]; !isIPPort(first) {
			ptNames[first] = true
		}
	}

	if len(ptNames) == 0 {
		return nil, args, nil
	}

	pc, err = newPTClient()
	if err != nil {
		return nil, nil, err
	}
	for name := range ptNames {
		addr, err := pc.Start(name)
		if err != nil {
			pc.Close()
			return nil, nil, fmt.Errorf("starting pluggable transport %q: %w", name, err)
		}
		args = append(args, "--ClientTransportPlugin", name+" socks5 "+addr)
	}
	return pc, args, nil
}

// isIPPort checks whether s is in host:port form (to distinguish an IP from a transport name).
func isIPPort(s string) bool {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	return net.ParseIP(host) != nil
}

// torWriter receives the Tor process's stdout/stderr, extracts the
// bootstrap percentage, and sends every line to the logCh channel for
// display in the TUI's "Tor" tab.
type torWriter struct {
	onProgress func(int)
	ch         chan<- string
	tee        io.Writer // nil outside agent mode, see SetAgentLog
	buf        []byte
	lastPct    int
}

func (w *torWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(w.buf[:i]), "\r")
		w.buf = w.buf[i+1:]
		if line == "" {
			continue
		}
		if w.tee != nil {
			io.WriteString(w.tee, line+"\n") //nolint:errcheck
		}
		// Progress callback: looks for "Bootstrapped X%"
		if w.onProgress != nil {
			if idx := strings.Index(line, "Bootstrapped "); idx >= 0 {
				rest := line[idx+len("Bootstrapped "):]
				if j := strings.IndexByte(rest, '%'); j > 0 {
					if pct, err := strconv.Atoi(strings.TrimSpace(rest[:j])); err == nil && pct != w.lastPct {
						w.lastPct = pct
						w.onProgress(pct)
					}
				}
			}
		}
		// Send to the channel (non-blocking: if full, silently discard)
		select {
		case w.ch <- line:
		default:
		}
	}
	return len(p), nil
}

// macDylibRuntimeName is the name libevent must be extracted under
// alongside the tor binary on macOS: the embedded tor references it as
// "@executable_path/libevent-2.1.7.dylib" (load command fixed at build
// time by the Tor Project), so the on-disk file name must match
// exactly. An embedded Tor shipping a different libevent requires
// updating this constant accordingly.
const macDylibRuntimeName = "libevent-2.1.7.dylib"

// extractBinary writes the embedded tor binary into a dedicated
// temporary directory and makes it executable. On macOS it also
// extracts libevent.dylib into the same directory (the embedded tor
// isn't static on this platform, unlike linux/amd64) and applies an
// ad-hoc signature to both files: on Apple Silicon the kernel refuses
// to run a Mach-O with no signature at all. Returns the tor binary's
// path and a cleanup function to call when the tor process closes.
func extractBinary() (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "neutrino-tor-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	path = filepath.Join(dir, "tor")
	if err = os.WriteFile(path, torBinary, 0700); err != nil {
		cleanup()
		return "", nil, err
	}

	if runtime.GOOS == "darwin" && len(dylibBinary) > 0 {
		dylibPath := filepath.Join(dir, macDylibRuntimeName)
		if err = os.WriteFile(dylibPath, dylibBinary, 0644); err != nil {
			cleanup()
			return "", nil, err
		}
		if err = adhocSignDarwin(dylibPath); err != nil {
			cleanup()
			return "", nil, err
		}
	}

	if err = adhocSignDarwin(path); err != nil {
		cleanup()
		return "", nil, err
	}

	return path, cleanup, nil
}

// adhocSignDarwin applies an ad-hoc signature (codesign --sign -) to the
// given file. No-op on platforms other than macOS. Necessary because
// the tor/lyrebird binaries in the official Tor Project bundle aren't
// signed at all: on Apple Silicon the kernel refuses to map a
// completely unsigned Mach-O as executable, even ad-hoc. codesign is
// part of the OS (doesn't require Xcode).
func adhocSignDarwin(path string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	out, err := exec.Command("codesign", "--force", "--sign", "-", path).CombinedOutput()
	if err != nil {
		return errors.New(i18n.T("tornode.err_codesign", path, err, string(out)))
	}
	return nil
}

// HasCircuits returns true if Tor has at least one circuit in BUILT
// state and new circuits are still being built (torHealth.buildsFailing).
// Uses the control port, doesn't require SOCKS5 connections and
// responds in milliseconds.
func (n *Node) HasCircuits() bool {
	n.mu.Lock()
	t, h := n.t, n.health
	n.mu.Unlock()
	if t == nil || t.Control == nil {
		return false
	}
	if h != nil && h.buildsFailing() {
		return false
	}
	n.ctlMu.Lock()
	kvs, err := t.Control.GetInfo("circuit-status")
	n.ctlMu.Unlock()
	if err != nil {
		return false
	}
	for _, kv := range kvs {
		if strings.Contains(kv.Val, "BUILT") {
			return true
		}
	}
	return false
}

// HSHealthy reports whether this node's onion services are reachable as
// far as Tor can tell: a descriptor uploaded by the current process, the
// uploads and the introduction point circuits not failing in a row
// (torHealth.servicesUp). False while Restart replaces the process.
func (n *Node) HSHealthy() bool {
	n.mu.Lock()
	t, h, has := n.t, n.health, len(n.onions) > 0
	n.mu.Unlock()
	return t != nil && has && h != nil && h.servicesUp()
}

// DialContext connects to network/addr through Tor's SOCKS5 proxy.
// The SOCKS5 dialer is created once (on first use) and reused for all
// subsequent connections: avoids a round-trip to the control port for
// every connection and makes calls immune to the caller's HTTP context
// timeout during init.
func (n *Node) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.watchedDial("")(ctx, network, addr)
}

// dialerFor returns the dialer of the current process for token ("" the
// shared one), created on first use; Restart drops them.
func (n *Node) dialerFor(ctx context.Context, token string) (*tor.Dialer, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.t == nil {
		return nil, errors.New(i18n.T("tornode.err_restarting"))
	}
	if token == "" {
		if n.dialer == nil {
			n.ctlMu.Lock()
			d, err := n.t.Dialer(ctx, nil)
			n.ctlMu.Unlock()
			if err != nil {
				return nil, errors.New(i18n.T("tornode.err_dialer", err))
			}
			n.dialer = d
		}
		return n.dialer, nil
	}
	if n.isolatedDialers == nil {
		n.isolatedDialers = make(map[string]*tor.Dialer)
	}
	if d, ok := n.isolatedDialers[token]; ok {
		return d, nil
	}
	n.ctlMu.Lock()
	d, err := n.t.Dialer(ctx, &tor.DialConf{
		ProxyAuth: &proxy.Auth{User: token, Password: token},
	})
	n.ctlMu.Unlock()
	if err != nil {
		return nil, errors.New(i18n.T("tornode.err_isolated_dialer", token, err))
	}
	n.isolatedDialers[token] = d
	return d, nil
}

// hsRefetchInterval bounds the HSFETCH requests and the rendezvous
// closes refetchAfterDialFailure issues for one onion address.
const hsRefetchInterval = time.Minute

// due reports whether key has no entry in m newer than
// hsRefetchInterval, recording now when it does; stale entries are
// dropped. The caller holds refetchMu.
func due(m map[string]time.Time, key string, now time.Time) bool {
	if last, ok := m[key]; ok && now.Sub(last) < hsRefetchInterval {
		return false
	}
	for k, t := range m {
		if now.Sub(t) >= hsRefetchInterval {
			delete(m, k)
		}
	}
	m[key] = now
	return true
}

// refetchAfterDialFailure handles a dial that just failed to reach an
// onion address, opened with the SOCKS username socksUser ("" for the
// shared dialer).
//
// First it closes the joined client rendezvous circuits to that address
// opened with the same username, at most once per hsRefetchInterval per
// address and username. Tor attaches every new stream to an existing
// joined rendezvous circuit and never closes one whose streams time out:
// when the service's Tor process went away and the teardown of the
// spliced circuit never reached the client, every later stream waits on
// a dead circuit, regardless of any newer descriptor. Closing it makes
// the next stream build a new rendezvous.
//
// Then it asks Tor for a fresh descriptor, at most once per
// hsRefetchInterval per address. Tor's client keeps using a cached
// descriptor while any of its introduction points counts as usable, and
// an introduction point's failure is forgotten after two minutes: when
// the service restarted with new introduction points (same address, new
// Tor process), the stale descriptor is never refetched. A pending
// descriptor request is likewise never retried while it hangs. HSFETCH
// launches a new request to an HSDir not queried recently, regardless of
// the pending one; a newer descriptor replaces the cached one. A dial
// the caller cancelled is not a reachability failure and is ignored.
func (n *Node) refetchAfterDialFailure(addr, socksUser string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}
	host = strings.ToLower(host)
	if !strings.HasSuffix(host, ".onion") {
		return
	}
	onion := strings.TrimSuffix(host, ".onion")
	now := time.Now()
	n.refetchMu.Lock()
	if n.refetchAt == nil {
		n.refetchAt = make(map[string]time.Time)
	}
	if n.closeAt == nil {
		n.closeAt = make(map[string]time.Time)
	}
	doClose := due(n.closeAt, onion+"\x00"+socksUser, now)
	doFetch := due(n.refetchAt, onion, now)
	fetch, closeRend := n.fetchDesc, n.closeRend
	n.refetchMu.Unlock()
	if !doClose && !doFetch {
		return
	}
	if fetch == nil {
		fetch = func(a string) error {
			t := n.proc()
			if t == nil {
				return errors.New(i18n.T("tornode.err_restarting"))
			}
			n.ctlMu.Lock()
			defer n.ctlMu.Unlock()
			return t.Control.GetHiddenServiceDescriptorAsync(a, "")
		}
	}
	if closeRend == nil {
		closeRend = n.closeJoinedRendCircuits
	}
	go func() {
		stamp := func() string { return time.Now().Format("Jan 02 15:04:05.000") }
		if doClose {
			ids, cerr := closeRend(onion, socksUser)
			if agentLog != nil && (len(ids) > 0 || cerr != nil) {
				fmt.Fprintf(agentLog, "%s [neutrino] CLOSECIRCUIT %v (rendezvous to %s) after a failed dial: %v\n", stamp(), ids, onion, cerr)
			}
		}
		if doFetch {
			ferr := fetch(onion)
			if agentLog != nil {
				fmt.Fprintf(agentLog, "%s [neutrino] HSFETCH %s after a failed dial: %v\n", stamp(), onion, ferr)
			}
		}
	}()
}

// closeJoinedRendCircuits closes, through the control port, the joined
// client rendezvous circuits to onion opened with socksUser, and
// returns their IDs.
func (n *Node) closeJoinedRendCircuits(onion, socksUser string) ([]string, error) {
	t := n.proc()
	if t == nil {
		return nil, errors.New(i18n.T("tornode.err_restarting"))
	}
	n.ctlMu.Lock()
	defer n.ctlMu.Unlock()
	info, err := t.Control.GetInfo("circuit-status")
	if err != nil {
		return nil, err
	}
	var status strings.Builder
	for _, kv := range info {
		if kv.Key == "circuit-status" {
			status.WriteString(kv.Val)
			status.WriteByte('\n')
		}
	}
	var closed []string
	for _, id := range joinedRendCircuits(status.String(), onion, socksUser) {
		if cerr := t.Control.CloseCircuit(id, nil); cerr != nil {
			err = cerr
			continue
		}
		closed = append(closed, id)
	}
	return closed, err
}

// joinedRendCircuits returns the IDs, from a GETINFO circuit-status
// reply, of the client rendezvous circuits in state HSCR_JOINED to
// onion (without ".onion") whose SOCKS username is socksUser (absent
// when socksUser is "").
func joinedRendCircuits(status, onion, socksUser string) []string {
	var ids []string
	for _, line := range strings.Split(status, "\n") {
		fields := splitCircuitStatusLine(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		kv := make(map[string]string)
		for _, f := range fields[2:] {
			if k, v, ok := strings.Cut(f, "="); ok {
				kv[k] = v
			}
		}
		if kv["PURPOSE"] != "HS_CLIENT_REND" || kv["HS_STATE"] != "HSCR_JOINED" || kv["REND_QUERY"] != onion {
			continue
		}
		user := kv["SOCKS_USERNAME"]
		if u, uerr := strconv.Unquote(user); uerr == nil {
			user = u
		}
		if user != socksUser {
			continue
		}
		ids = append(ids, fields[0])
	}
	return ids
}

// splitCircuitStatusLine splits a circuit-status line on spaces, keeping
// a quoted value (with its backslash escapes) in one field.
func splitCircuitStatusLine(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuote, escaped := false, false
	for _, r := range line {
		switch {
		case escaped:
			escaped = false
		case inQuote && r == '\\':
			escaped = true
		case r == '"':
			inQuote = !inQuote
		case r == ' ' && !inQuote:
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

// SocksAddr returns the local "host:port" of Tor's SOCKS5 proxy, queried
// live from the control port (same GETINFO net/listeners/socks lookup
// bine's own Dialer does internally, see cretz/bine@v0.2.0/tor/dialer.go)
// rather than cached, since the embedded tor always starts with
// "--SocksPort auto" and the port is only known after Tor has bound it.
func (n *Node) SocksAddr() (string, error) {
	n.mu.Lock()
	t := n.t
	n.mu.Unlock()
	if t == nil {
		return "", errors.New(i18n.T("tornode.err_socks_addr", errors.New("tor not started")))
	}
	n.ctlMu.Lock()
	info, err := t.Control.GetInfo("net/listeners/socks")
	n.ctlMu.Unlock()
	if err != nil {
		return "", errors.New(i18n.T("tornode.err_socks_addr", err))
	}
	if len(info) != 1 || info[0].Key != "net/listeners/socks" || strings.HasPrefix(info[0].Val, "unix:") {
		return "", errors.New(i18n.T("tornode.err_socks_addr", errors.New("no tcp socks listener")))
	}
	return info[0].Val, nil
}

// DialerForToken returns a DialContext that uses a Tor circuit isolated
// for the token. Connections with the same token share the circuit;
// different tokens get separate circuits via IsolateSOCKSAuth (distinct
// SOCKS5 credentials). The dialer is created once per token and reused
// for subsequent connections. ctx covers only this construction
// (n.t.Dialer, which with bine doesn't do blocking network I/O, it
// only builds a local wrapper, SOCKS5 authentication happens on the
// first real dial), accepted anyway for consistency with the
// transport.Transport interface, of which this is the only real caller.
func (n *Node) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	if _, err := n.dialerFor(ctx, token); err != nil {
		return nil, err
	}
	return n.watchedDial(token), nil
}

// watchedDial dials through the current process with the dialer of
// socksUser ("" the shared one), looked up at every dial so a dialer
// handed out before a Restart reaches the new process, followed by
// refetchAfterDialFailure on an error.
func (n *Node) watchedDial(socksUser string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d, err := n.dialerFor(context.Background(), socksUser)
		if err != nil {
			return nil, err
		}
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			n.refetchAfterDialFailure(addr, socksUser, err)
		}
		return conn, err
	}
}

// AddHiddenService creates a Tor v3 hidden service with the given
// Ed25519 key (standard Go format: seed || pubkey, 64 bytes).
// Returns a net.Listener, the full .onion address, and the local TCP
// address (e.g. "127.0.0.1:PORT") the listener accepts direct connections on.
// The hidden service exposes port 80 externally. The local listener is
// the node's own, kept across a Restart, which publishes the service
// again on it.
func (n *Node) AddHiddenService(ctx context.Context, privKey ed25519.PrivateKey) (net.Listener, string, string, error) {
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", errors.New(i18n.T("tornode.err_hidden_service", err))
	}
	ol := &onionListener{node: n, key: privKey, local: local}
	if err := n.publish(ctx, ol); err != nil {
		local.Close()
		return nil, "", "", err
	}
	n.mu.Lock()
	n.onions = append(n.onions, ol)
	n.mu.Unlock()
	onion := ol.svc.ID + ".onion"
	ol.addr = onionAddr(fmt.Sprintf("%s:%d", onion, ol.svc.RemotePorts[0]))
	return ol, onion, local.Addr().String(), nil
}

// publish adds l's onion service to the current process, on l's local
// listener, and waits for its descriptor to be uploaded. The wait follows
// the descriptor events on the event connection, registered before the
// service is added so that no upload goes unseen.
func (n *Node) publish(ctx context.Context, l *onionListener) error {
	n.mu.Lock()
	t, h := n.t, n.health
	n.mu.Unlock()
	if t == nil {
		return errors.New(i18n.T("tornode.err_hidden_service", errors.New(i18n.T("tornode.err_restarting"))))
	}
	pub := l.key.Public().(ed25519.PublicKey)
	var w *uploadWaiter
	if h != nil {
		id := torutil.OnionServiceIDFromV3PublicKey(tored25519.PublicKey(pub))
		h.addService(id)
		w = h.waitUpload(id)
		defer h.stopWaiting(w)
	}
	n.ctlMu.Lock()
	svc, err := t.Listen(ctx, &tor.ListenConf{
		RemotePorts:   []int{80},
		Key:           tored25519.FromCryptoPrivateKey(l.key),
		LocalListener: l.local,
		NoWait:        true,
	})
	n.ctlMu.Unlock()
	if err != nil {
		return errors.New(i18n.T("tornode.err_hidden_service", err))
	}
	if w != nil {
		select {
		case err = <-w.done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			n.ctlMu.Lock()
			svc.Close() //nolint:errcheck // the publication error is the one reported
			n.ctlMu.Unlock()
			return errors.New(i18n.T("tornode.err_hidden_service", err))
		}
		h.servicePublished()
	}
	n.mu.Lock()
	l.svc = svc
	n.mu.Unlock()
	return nil
}

// onionListener is the net.Listener returned by AddHiddenService: the
// node's local TCP listener the onion service of the current process
// forwards to. Accept after Close returns the local listener's "use of
// closed network connection" error.
type onionListener struct {
	node  *Node
	key   ed25519.PrivateKey
	svc   *tor.OnionService // of the current process, replaced by Restart under node.mu
	local net.Listener
	addr  onionAddr
}

func (l *onionListener) Accept() (net.Conn, error) { return l.local.Accept() }

// Close deletes the onion service from the current process and closes
// the local listener.
func (l *onionListener) Close() error {
	n := l.node
	n.mu.Lock()
	for i, o := range n.onions {
		if o == l {
			n.onions = append(n.onions[:i], n.onions[i+1:]...)
			break
		}
	}
	svc := l.svc
	n.mu.Unlock()
	var err error
	if svc != nil {
		n.ctlMu.Lock()
		err = svc.Close()
		n.ctlMu.Unlock()
	}
	if lerr := l.local.Close(); err == nil {
		err = lerr
	}
	return err
}

func (l *onionListener) Addr() net.Addr { return l.addr }

// onionAddr is "<serviceID>.onion:<virtport>", fixed at creation.
type onionAddr string

func (a onionAddr) Network() string { return "tcp" }
func (a onionAddr) String() string  { return string(a) }

// Close closes all hidden services and the Tor process.
// Also removes the embedded binary's temporary file, if present.
//
// bine leaves orphaned goroutines blocked on control.Conn.HandleNextEvent/Peek(3)
// with c.readLock held after an EventWait returns (the bootstrap wait of
// tor.Start). Calling DelOnion or Signal("HALT") before the process exits
// leads to a deadlock.
// Solution: cancel the process first via ProcessCancelFunc, so the TCP
// closes, Peek(3) returns with an error, and c.readLock is released.
func (n *Node) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	// Terminate the Tor process first to unblock any bine goroutines
	// stuck on Peek(3) with readLock held.
	if n.t != nil && n.t.ProcessCancelFunc != nil {
		n.t.ProcessCancelFunc()
	}
	// Brief wait for the TCP to close and the goroutines to release readLock.
	time.Sleep(150 * time.Millisecond)
	n.ctlMu.Lock()
	for _, o := range n.onions {
		if o.svc != nil {
			o.svc.Close() // can fail (connection already closed), error ignored
		}
		o.local.Close()
	}
	n.onions = nil
	var err error
	if n.t != nil {
		err = n.t.Close()
		n.t = nil
	}
	n.ctlMu.Unlock()
	n.releaseProcessLocked()
	return err
}

// releaseProcessLocked releases what the process leaves besides itself:
// the event connection, the extracted binary, the pluggable transports.
// The caller holds n.mu.
func (n *Node) releaseProcessLocked() {
	if n.stopEvents != nil {
		n.stopEvents()
		n.stopEvents = nil
	}
	if n.cleanup != nil {
		n.cleanup()
		n.cleanup = nil
	}
	if n.ptc != nil {
		n.ptc.Close()
		n.ptc = nil
	}
}

// Restart stops the Tor process and starts a new one with the same
// bridges, waiting for its bootstrap as StartTorReady does, then
// publishes every onion service again with the same key on the same
// local listener: the addresses do not change and the servers accepting
// on the listeners keep running. Dialers are created again on the new
// process at their next dial; the log goes on on the same channel.
// Connections open through the old process are lost. On error the node
// has no process: HasCircuits and HSHealthy report false and a new
// Restart can be tried.
func (n *Node) Restart() error {
	n.restartMu.Lock()
	defer n.restartMu.Unlock()

	n.mu.Lock()
	old := n.t
	n.t = nil
	n.dialer, n.isolatedDialers, n.health = nil, nil, nil
	if old != nil && old.ProcessCancelFunc != nil {
		old.ProcessCancelFunc()
	}
	n.releaseProcessLocked()
	onions := append([]*onionListener(nil), n.onions...)
	for _, o := range onions {
		o.svc = nil // its process is gone, nothing to delete
	}
	ctx, bridges, logCh := n.ctx, n.bridges, n.logCh
	n.mu.Unlock()
	if old != nil {
		// As in Close: the cancelled process releases bine's read lock
		// before the controller is closed.
		time.Sleep(150 * time.Millisecond)
		n.ctlMu.Lock()
		old.Close() //nolint:errcheck // the process is already cancelled
		n.ctlMu.Unlock()
	}
	n.refetchMu.Lock()
	n.refetchAt, n.closeAt = nil, nil
	n.refetchMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	fresh, err := startReady(ctx, StartConfig{Bridges: bridges, logCh: logCh}, DefaultBootstrapStallTimeout, nil)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.t, n.cleanup, n.ptc, n.health, n.stopEvents = fresh.t, fresh.cleanup, fresh.ptc, fresh.health, fresh.stopEvents
	n.mu.Unlock()
	for _, o := range onions {
		pctx, cancel := context.WithTimeout(ctx, republishTimeout)
		err := n.publish(pctx, o)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

// republishTimeout bounds the wait for each onion service's descriptor
// upload after a Restart.
const republishTimeout = 3 * time.Minute

// startReady is StartTorReady, replaced in tests of Restart.
var startReady = StartTorReady
