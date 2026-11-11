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
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // Android/Termux often lacks system tzdata: without this, time.Local would silently fall back to UTC, skewing timestamps shown in the TUI by hours

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/argon2"
	"golang.org/x/term"

	"neutrino/internal/client"
	"neutrino/internal/client/tui"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/qroptical"
	"neutrino/internal/qrscan"
	"neutrino/internal/server"
	"neutrino/internal/shared"
	"neutrino/internal/syslock"
	"neutrino/internal/termuxenv"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
	"neutrino/internal/usbwatch"
	"neutrino/internal/version"
)

// qrPersonalOverlay, when non-nil, renders a QR image with a center
// overlay for one specific identity (matched by username) instead of the
// plain code, populated only by a build-tag-gated file not part of the
// default build (nil here). pixelsPerModule, not a total image size: see
// qrscan.PixelsPerModule for why a fixed total size is unreliable at a
// large QR version.
var qrPersonalOverlay func(username string, content []byte, pixelsPerModule int) (image.Image, bool)

// agentMain runs the "agent" subcommand, populated only by a
// build-tag-gated file (neutrino_agent) not part of the default build
// (nil here, the subcommand doesn't exist).
var agentMain func(args []string)

// agentSession, when non-nil, replaces the interactive wizard/login in
// runOnce: creates or unlocks the keystore from credentials supplied by
// agent mode instead of the terminal. Set only by agentMain.
var agentSession func(ksPath, cfgPath string) (*keystore.UnlockedSlot, config.Config)

// usbEvents returns the channel of USB data device connections the
// usbNuke trigger listens to. Replaced by agent mode with a source the
// tests drive.
var usbEvents = usbwatch.Watch

func usage() string {
	cfgPath := "~/.config/neutrino/config.json" // readable fallback
	if ksPath, err := keystore.DefaultPath(); err == nil {
		cfgPath = configPath(ksPath)
	}
	return i18n.T("cli.usage", version.Full(), cfgPath)
}

// loadActiveLang reads the language saved in config (if any) without
// unlocking the encrypted keystore, localizes CLI messages from the very
// first moment, before even knowing which subcommand was invoked.
func loadActiveLang() i18n.Lang {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		return i18n.LangEN
	}
	cfg, err := config.Load(configPath(ksPath))
	if err != nil {
		return i18n.LangEN
	}
	return i18n.ParseLang(cfg.Lang)
}

func main() {
	// Zeroes its own core dump limit: a process crash must never be able
	// to write the RAM image (identityKey, relationship keys, in-transit
	// plaintext) to disk. Best-effort: a process can only ever *lower* its
	// own RLIMIT_CORE, no privilege required; ignored if unsupported.
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})

	termuxenv.FixLocalTimezone()
	i18n.SetActive(loadActiveLang())

	remaining := os.Args[1:]
	if len(remaining) == 0 {
		runMain("")
		return
	}

	switch remaining[0] {
	case "__pod":
		// Hidden subcommand, reached only via spawnPod's self-exec,
		// never meant to be typed by a user, not listed in usage().
		runPod()
	case "add-identity":
		runAddIdentity()
	case "agent":
		if agentMain == nil {
			fmt.Fprint(os.Stderr, i18n.T("cli.unknown_command", remaining[0], usage()))
			os.Exit(1)
		}
		agentMain(remaining[1:])
	case "backup":
		runBackup()
	case "debug":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, i18n.T("cli.debug_usage"))
			os.Exit(1)
		}
		runDebug(remaining[1])
	case "lang":
		runLang(remaining[1:])
	case "qr":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, i18n.T("cli.qr_usage"))
			os.Exit(1)
		}
		switch remaining[1] {
		case "send":
			runQRSend(remaining[2:])
		case "receive":
			runQRReceive(remaining[2:])
		default:
			fmt.Fprintln(os.Stderr, i18n.T("cli.qr_unknown_subcommand", remaining[1]))
			os.Exit(1)
		}
	case "restore":
		runRestore()
	case "show-qr":
		runShowQR()
	case "sync":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, i18n.T("cli.sync_usage"))
			os.Exit(1)
		}
		switch remaining[1] {
		case "export":
			runSyncExport()
		case "import":
			if len(remaining) < 3 {
				fmt.Fprintln(os.Stderr, i18n.T("cli.sync_import_usage"))
				os.Exit(1)
			}
			if remaining[2] == "--camera" {
				runSyncImportQR()
			} else {
				runSyncImport(remaining[2:])
			}
		default:
			fmt.Fprintln(os.Stderr, i18n.T("cli.sync_unknown_subcommand", remaining[1]))
			os.Exit(1)
		}
	case "version", "--version", "-v":
		fmt.Print(i18n.T("cli.version", version.Full()))
	case "--help", "-h", "help":
		fmt.Print(usage())
	default:
		fmt.Fprint(os.Stderr, i18n.T("cli.unknown_command", remaining[0], usage()))
		os.Exit(1)
	}
}

// ── main bootstrap ─────────────────────────────────────────────────────────

// addressFromPubForNet computes the network address reachable from an
// Ed25519 public key, using the right algorithm for netKind, Tor
// (OnionAddressFromPub) or I2P (I2PAddressFromPub, requires the
// birational Ed25519↔X25519 map, see internal/shared/i2p.go). Only the
// public key is needed, never the private one: applies equally to one's
// own address and to a contact's.
func addressFromPubForNet(netKind transport.Kind, pub ed25519.PublicKey) string {
	if netKind == transport.KindI2P {
		addr, err := shared.I2PAddressFromPub(pub)
		if err != nil {
			return ""
		}
		return addr
	}
	return shared.OnionAddressFromPub(pub)
}

// loadBridges reads the bridge file through internal/tornode
// (LoadBridgeFile).
func loadBridges(path string) (*tornode.BridgeConfig, error) {
	return tornode.LoadBridgeFile(path)
}

func filterBridgesByTransport(bc *tornode.BridgeConfig, transport string) *tornode.BridgeConfig {
	return tornode.FilterBridgesByTransport(bc, transport)
}

// fmtDuration formats a duration as "Xs" under a minute, "Ym Zs" otherwise
// used to show how long each individual startup phase takes (Tor/I2P
// bootstrap, hidden service publication), never the cumulative time since
// the start.
func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	m := int(d.Minutes())
	s := int(d.Seconds()) % 60
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

// runMain is the interactive startup entry point. A single call to
// runOnce (below) covers the whole process lifetime: a duress secret
// typed at the interface lock DURING an already-active session, or at
// the login screen itself (unlockKeystoreSession, by construction of
// the N-slot format, indistinguishable from any other identity's
// password at that point), or a nuke trigger (/sec-nukex, the automatic
// "nuke a tempo", remote_nuke on the target side), none of them ever
// make runOnce return early: its own internal loop promotes to the
// shared duress identity and keeps going, on the same Tor/I2P node,
// never back to a login prompt. runOnce only returns on an ordinary
// quit (or a fatal() error, which exits the process directly).
//
// netOverride, set only by the agent, forces the transport network and
// skips the step before connecting (preConnect).
func runMain(netOverride string) {
	runOnce(netOverride)
}

// buildFakeContact builds one fabricated contact for duress's mirrored
// address book with cfg's decoy_* parameters (keystore.NewDecoyContact).
func buildFakeContact(cfg config.Config, existingFirstNames map[string]bool) keystore.Contact {
	return keystore.NewDecoyContact(cfg.Lang, cfg.DecoySecondaryLangs, cfg.DecoySecondaryLangPct, cfg.DecoyIntlPct, cfg.DecoyInitialPct, existingFirstNames)
}

// runOnce runs a single complete session (wizard/unlock → network
// bootstrap → server → TUI), returns true if the session ended because of
// a duress secret typed at the interface lock while already active (the
// caller, runMain above, must call it again), false for any other exit
// (normal quit, /sec-nukex, which terminates the process itself via os.Exit).
func runOnce(netOverride string) {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	cfgPath := configPath(ksPath)

	var session *keystore.UnlockedSlot
	var cfg config.Config
	if agentSession != nil {
		session, cfg = agentSession(ksPath, cfgPath)
	} else if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		session, cfg = runWizard(ksPath, cfgPath)
	} else {
		i18n.SetActive(i18n.ParseLang(config.LoadLang(cfgPath)))
		// Which identity this password combination opens, real or the
		// shared duress one, is decided purely by which slot answers
		// (see keystore.LoadAndUnlock): there is no separate "duress
		// detected" branch at login. Every identity, duress included,
		// starts the same session; the few places that behave
		// differently check session.Identity.IsDuress.
		session = unlockKeystoreSession(ksPath)
		cfg = sessionSettings(session, cfgPath)
	}

	// cfgMu guards cfg from here on: the TUI changes it (/cfg-settings,
	// /cfg-reset, lock and time nuke thresholds) while background
	// goroutines read it. currentCfg returns a copy; updateCfg applies a
	// change, saves it into the settings section and keeps it only if
	// the save succeeded.
	var cfgMu sync.Mutex
	currentCfg := func() config.Config {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		return cfg
	}
	updateCfg := func(change func(*config.Config) error) error {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		next := cfg
		if err := change(&next); err != nil {
			return err
		}
		if err := saveSessionSettings(session, ksPath, next); err != nil {
			return err
		}
		cfg = next
		return nil
	}

	// Step before connecting: network and bridges, chosen after the login
	// and before Tor/I2P start. The transport network is the saved one
	// ("tor" by default), or the agent's override.
	netKind := transport.KindTor
	if netOverride != "" {
		k, err := transport.ParseKind(netOverride)
		if err != nil {
			fatal(i18n.T("cli.net_invalid", netOverride))
		}
		netKind = k
	} else {
		preConnect(ksPath, currentCfg, updateCfg)
		if k, err := transport.ParseKind(currentCfg().Net); err == nil {
			netKind = k
		}
	}

	addressFromPub := func(pub ed25519.PublicKey) string {
		return addressFromPubForNet(netKind, pub)
	}

	srvCfg := server.ServerConfig{
		PingInterval:    cfg.PingDuration(),
		CleanupInterval: cfg.CleanupDuration(),
	}
	senderKeyInterval := cfg.SenderKeyDuration()
	pendingSlotLimit := cfg.PendingSlotLimitOrDefault()
	messageRetryDelay := cfg.MessageRetryDelayDuration()
	pendingEscalationAge := cfg.PendingEscalationAgeDuration()
	messageTTL := cfg.MessageTTLDuration()
	senderKeyMessageBudget := cfg.SenderKeyMessageBudgetOrDefault()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	netName := "Tor"
	switch netKind {
	case transport.KindTor:
	case transport.KindI2P:
		netName = "I2P"
	default:
		netName = string(netKind)
	}

	// Starts the transport network and publishes the hidden
	// service/destination (the two slowest phases). The process is tied
	// to ctx (lifetime = user session), not a fixed timeout. The 3-minute
	// timeout covers only the initial bootstrap: if it doesn't complete,
	// it exits.
	bootstrapDone := make(chan struct{})
	go func() {
		select {
		case <-bootstrapDone:
		case <-time.After(3 * time.Minute):
			fmt.Fprintln(os.Stderr, i18n.T("cli.err_net_timeout", netName))
			// cancel(), not os.Exit(): at this point transport.Start
			// (below) may have already spawned the embedded Tor/I2P
			// subprocess, still blocked on the same goroutine as runMain
			// a direct os.Exit() here would orphan it (none of
			// runMain's defers ever run). Cancelling ctx propagates to
			// the processCtx derived inside tor.StartTor/i2pnode.StartI2p
			// (both pass it to exec.CommandContext), terminating the
			// process even while still blocked in startup;
			// transport.Start then unblocks and returns an error, handled
			// by the "if err != nil" path further below, the actual
			// exit happens there, after the subprocess is already dead.
			cancel()
		}
	}()

	// Phase 1: network bootstrap, shows real percentage by parsing the
	// logs. Bridges are a Tor-only concept (bypassing censorship of public
	// Tor relays): with bridges_enabled, loads the saved bridges and
	// filters both their bridge_default lines (bridgeCfg) and, for
	// transport.Start's automatic retry, their bridge_fallback lines
	// (bridgeFallbackCfg). No effect on I2P.
	var bridgeCfg, bridgeFallbackCfg *tornode.BridgeConfig
	if netKind == transport.KindTor {
		switch {
		case cfg.BridgesEnabled:
			bc, err := loadBridges(bridgesPath(ksPath))
			if err != nil {
				fmt.Fprint(os.Stderr, i18n.T("cli.warn_bridges_enabled_no_file", err))
			} else {
				filtered := filterBridgesByTransport(bc, cfg.BridgeDefault)
				if len(filtered.Lines) == 0 {
					fmt.Fprint(os.Stderr, i18n.T("cli.warn_no_bridges_for_transport", cfg.BridgeDefault))
				} else {
					bridgeCfg = filtered
				}
				if fb := filterBridgesByTransport(bc, cfg.BridgeFallback); len(fb.Lines) > 0 {
					bridgeFallbackCfg = fb
				}
			}
		}
	}
	var bootLog []string
	elapsed := shared.Now
	// First line of the boot, always, both on the raw terminal (visible
	// before the TUI takes over the screen) and in Console once it's
	// running: the running version is the first thing visible in any log
	// provided for diagnosis, without having to ask for it separately or
	// rely on /info.
	fmt.Print(i18n.T("cli.version", version.Full()))
	bootLog = append(bootLog, strings.TrimSpace(i18n.T("cli.version", version.Full())))
	phase1Start := time.Now()
	if bridgeCfg != nil {
		fmt.Print(i18n.T("cli.tor_bootstrap_bridge_start", elapsed()))
	} else {
		fmt.Print(i18n.T("cli.net_bootstrap_start", elapsed(), netName))
	}
	lastPct := -1
	var bootstrapActive int32 = 1 // zeroed right after Start to block late callbacks
	node, err := transport.Start(ctx, netKind, transport.StartConfig{
		OnProgress: func(pct int) {
			if atomic.LoadInt32(&bootstrapActive) == 0 {
				return
			}
			if pct > lastPct {
				lastPct = pct
				if bridgeCfg != nil {
					fmt.Print(i18n.T("cli.tor_bootstrap_bridge_progress", elapsed(), pct))
				} else {
					fmt.Print(i18n.T("cli.net_bootstrap_progress", elapsed(), netName, pct))
				}
			}
		},
		Bridges:         bridgeCfg,
		BridgesFallback: bridgeFallbackCfg,
		// BridgeBootstrapTimeout left unset: zero → transport.startTor uses
		// tornode.DefaultBridgeBootstrapTimeout, no dedicated config/CLI
		// option.
		OnBridgeFallback: func() {
			// The bridgeCfg (bridge_default) attempt didn't complete the
			// bootstrap in time, restarts from scratch with
			// bridgeFallbackCfg (bridge_fallback), a new Tor process:
			// without this notice the percentage would seem to stall or
			// go backward with no explanation.
			fmt.Println()
			fmt.Print(i18n.T("cli.tor_bridge_fallback_start", elapsed()))
			lastPct = -1
		},
	})
	atomic.StoreInt32(&bootstrapActive, 0)
	close(bootstrapDone)
	if err != nil {
		fmt.Println()
		if ctx.Err() != nil {
			// Exit triggered by the bootstrap watchdog above (cancel()),
			// not a real network error, the timeout message was already
			// printed there, no subprocess to close (node was never
			// assigned: the subprocess is already dead from ctx's
			// cancellation propagated inside transport.Start).
			os.Exit(1)
		}
		if bridgeCfg != nil && errors.Is(err, tornode.ErrBridgeBootstrapTimeout) {
			// Both bridge_default and (if present) bridge_fallback timed
			// out without completing the bootstrap: an explicit
			// suggestion instead of just the generic error below.
			fatal(i18n.T("cli.err_bridge_bootstrap_all_failed", netName))
		}
		fatal(i18n.T("cli.err_net_start", netName, err))
	}
	defer node.Close()
	// netCleanup manually redoes, in order, exactly what the two defers
	// above (cancel/node.Close) would do on runMain's natural return,
	// needed before any exit going through fatal()/os.Exit() further
	// below, since os.Exit() skips this function's entire defer stack,
	// orphaning the already-started Tor/I2P subprocess. Calling it takes
	// nothing away from the success path: the same defers stay
	// registered, but never get to run a second time because every
	// netCleanup() caller terminates right after with os.Exit(), which
	// also skips those now-redundant defers.
	netCleanup := func() {
		cancel()
		node.Close()
	}
	netBootstrapDoneMsg := i18n.T("cli.net_bootstrap_done", elapsed(), netName, fmtDuration(time.Since(phase1Start)))
	fmt.Println(netBootstrapDoneMsg)
	bootLog = append(bootLog, strings.TrimSpace(netBootstrapDoneMsg))

	// sysLockCh is tied to ctx, not to any identity, a single
	// subscription survives every iteration of the loop below (an OS
	// session-lock signal means the same thing regardless of which
	// identity is currently active).
	sysLockCh := syslock.Watch(ctx)

	// usbNukeCh carries the usbNuke trigger to the TUI: a USB data
	// interface added while usb_nuke_enabled is on, read at that moment.
	// Tied to ctx like sysLockCh.
	usbNukeCh := make(chan struct{}, 1)
	if usbCh := usbEvents(ctx); usbCh != nil {
		go func() {
			for range usbCh {
				if currentCfg().USBNukeEnabled {
					select {
					case usbNukeCh <- struct{}{}:
					default:
					}
				}
			}
		}()
	}

	// Forces exit after 4 seconds if shutdown stalls (Tor or pending
	// connections). Declared ONCE, outside the loop below: this defer
	// only fires on the function's actual return, never on a `continue`
	// (a nuke or duress trigger promoting to the next identity never
	// returns at all, see nukeRequested/duressWipeRequested below), so a
	// single registration here correctly covers however many identities
	// this call ends up cycling through, and only ever matters for the
	// one true exit path left (a normal quit, no trigger involved).
	defer func() {
		go func() {
			time.Sleep(4 * time.Second)
			os.Exit(0)
		}()
	}()

	// From here on, the loop below re-runs this process AS the identity
	// currently held in session/ks, once per identity ever activated in
	// this run: the first pass (the one just unlocked above), then once
	// more per nuke-triggered promotion to duress (see nukeRequested
	// below), for as long as that keeps happening. node/ctx/netCleanup
	// are shared across every pass, Tor/I2P is never restarted, and the
	// PREVIOUS identity's hidden service/server goroutine is never torn
	// down either: it's simply abandoned, left running with its own
	// (by then emptied) contacts, same anti-forensic principle as the
	// client-side session abandonment elsewhere in this design, never a
	// new observable signal like an onion address suddenly going dark.
	//
	// deviceLn is the file-level device hidden service, published once
	// while a real identity is open and withdrawn when the session moves
	// to duress, which cannot read the devices section.
	var deviceLn net.Listener
	var device *devicenet.Channel
	// deviceNukeCh/remoteNukeAckCh carry the device channel's remote_nuke
	// events to the TUI: a command received by this device, a command
	// of this device acknowledged by its target.
	deviceNukeCh := make(chan struct{}, 1)
	remoteNukeAckCh := make(chan string, 8)
	// alertClosedCh carries to the TUI the name of the target of an
	// alert closed on a sibling's state.
	alertClosedCh := make(chan string, 8)
	// staleSiblingCh/siblingDetachedCh carry to the TUI a sibling past
	// sibling_detach_after and the name of a sibling another device
	// detached.
	staleSiblingCh := make(chan tui.SiblingInfo, 8)
	siblingDetachedCh := make(chan string, 8)
	// siblingNoticeCh carries to the TUI Console lines about the sibling
	// network (a device that entered it, devices signed).
	siblingNoticeCh := make(chan string, 16)
	siblingNotice := func(line string) {
		select {
		case siblingNoticeCh <- line:
		default:
		}
	}
	// alertOpenedCh carries to the TUI an alert just opened on this
	// device.
	alertOpenedCh := make(chan tui.AlertInfo, 8)
	// identityUpdatedCh carries to the TUI the Console line of an
	// identity update received from a sibling and applied.
	identityUpdatedCh := make(chan string, 8)
	// duressUp, set by a trigger that left the device channel delivering
	// the self-alert, is closed once the duress identity's hidden
	// service is published (DeliverSelfAlert).
	var duressUp chan struct{}
	for {
		ks := session.Identity

		// Phase 2: hidden service publication (up to 3 attempts, an EOF on
		// the control port can happen if Tor hasn't stabilized the control
		// connection yet).
		phase2Start := time.Now()
		fmt.Print(i18n.T("cli.hs_publishing", elapsed()))
		var ln net.Listener
		var myAddr, localAddr string
		for attempt := 1; ; attempt++ {
			ln, myAddr, localAddr, err = node.AddHiddenService(ctx, ks.NetworkIdentityPrivKey())
			if err == nil {
				break
			}
			if attempt >= 3 {
				fmt.Println()
				netCleanup()
				fatal(i18n.T("cli.err_hidden_service", err))
			}
			fmt.Print(i18n.T("cli.hs_retry", attempt))
			time.Sleep(2 * time.Second)
		}
		hsPublishedDoneMsg := i18n.T("cli.hs_published_done", fmtDuration(time.Since(phase2Start)))
		fmt.Println(hsPublishedDoneMsg)
		if duressUp != nil {
			close(duressUp)
			duressUp = nil
		}
		bootLog = append(bootLog, strings.TrimSpace(i18n.T("cli.hs_publishing", elapsed()))+hsPublishedDoneMsg)

		// Opening a real identity queues the revocations of every alert
		// target or detached device that hosts it; the contact probe
		// cycle sends them.
		if _, err := session.ApplyAlertRevocations(ksPath); err != nil {
			client.Dbg("alert revocations: %v", err)
		}

		if deviceLn == nil {
			if d, ok := session.Devices(); ok {
				ln, _, _, dial, err := node.AddIsolatedHiddenService(ctx, d.DevicePrivKey())
				if err != nil {
					bootLog = append(bootLog, i18n.T("cli.err_device_service", err))
				} else {
					deviceLn = ln
					device = &devicenet.Channel{Session: session, KsPath: ksPath, Dial: dial, AddressFromPub: addressFromPub}
					device.OnNuke = func() {
						select {
						case deviceNukeCh <- struct{}{}:
						default:
						}
					}
					device.OnNukeAck = func(label string) {
						select {
						case remoteNukeAckCh <- label:
						default:
						}
					}
					device.OnAlertClosed = func(label string) {
						select {
						case alertClosedCh <- label:
						default:
						}
					}
					device.DetachAfter = func() time.Duration { return currentCfg().SiblingDetachAfterDuration() }
					device.OnStale = func(s keystore.SiblingEntry) {
						select {
						case staleSiblingCh <- tui.SiblingInfo{DeviceID: s.DeviceID, Label: s.Label, LastSeen: s.LastSeen}:
						default:
						}
					}
					device.OnSiblingJoined = func(j keystore.SiblingJoin) { siblingNotice(devicenet.SiblingJoinedLine(j)) }
					device.OnSiblingsSigned = func(labels []string) { siblingNotice(devicenet.SiblingsSignedLine(labels)) }
					device.OnDetached = func(label string) {
						select {
						case siblingDetachedCh <- label:
						default:
						}
					}
					device.UpdateState = func() ([]byte, bool) {
						data, err := devicenet.IdentityUpdateData(session)
						return data, err == nil
					}
					device.UpdateExpiry = func() time.Duration { return currentCfg().SiblingUpdateExpiryDuration() }
					device.ApplyUpdates = func(ups []keystore.Update) {
						devicenet.ApplyIdentityUpdates(ctx, session, ksPath, currentCfg(), ups, node.DialContext, addressFromPub, currentCfg().KnockHttpTimeoutDuration(), func(line string) {
							select {
							case identityUpdatedCh <- line:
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
						case alertOpenedCh <- info:
						default:
						}
					}
					device.Introduce = func(id []byte) {
						devicenet.IntroduceToSibling(ctx, session, node.DialContext, addressFromPub, id, currentCfg().KnockHttpTimeoutDuration())
					}
					device.Start(ctx, ln, func() time.Duration { return currentCfg().SiblingHeartbeatIntervalDuration() })
				}
			}
		}

		// Phase 3: startup complete
		phase3Start := time.Now()
		hsReadyMsg := i18n.T("cli.hs_ready", elapsed(), myAddr, fmtDuration(time.Since(phase3Start)))
		fmt.Print(hsReadyMsg)
		bootLog = append(bootLog, strings.TrimSpace(hsReadyMsg))

		// Mandatory mutuality on /knock: a getter, not a snapshot, because
		// ks.Contacts grows during the session (e.g. /cnt-add, or accepting a
		// contact card) and the server keeps running for the process's whole
		// lifetime. Uses ks.ContactIdentityPubs(), not a direct iteration over
		// ks.Contacts: this getter is invoked by an HTTP goroutine for every
		// incoming knock, concurrent with AddContact/DeleteContactByPub on the TUI
		// goroutine.
		knownContactPubsFn := func() [][]byte {
			return ks.ContactIdentityPubs()
		}

		// Forwards internal/server's internal diagnostics (KnockDHTag mutuality
		// filter, DecryptKnock outcomes, see internal/server/debug.go) to the
		// same sink as client.Dbg, already activatable with `neutrino debug
		// <file>` or `/pgm-debug on|off`, a single debug mechanism for the user,
		// not two. client.Dbg is already a no-op when debug isn't active: no
		// cost to wiring it up unconditionally here.
		server.SetDebug(func(msg string) { client.Dbg("%s", msg) })

		// Multi-room server.
		registry := server.NewRoomRegistry()
		knockCh := make(chan shared.KnockPayload, 16)
		go func() {
			if err := server.RunOnListener(ctx, ln, registry, ks.IdentityPrivKey(), ks.MLKEMDecap(), knockCh, knownContactPubsFn, srvCfg); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, i18n.T("cli.err_server", err))
			}
		}()

		// publishRootHiddenService publishes a NEW hidden service under ks's
		// CURRENT root and starts a second server.RunOnListener on it,
		// sharing the same registry/knockCh/cfg as the startup listener above
		// used by StartRootRotation/AdoptRootRotation. The old listener
		// stays active (no explicit teardown): online contacts migrate
		// immediately, offline ones will on their return, no need to shut it
		// down specifically for them.
		publishRootHiddenService := func() (string, error) {
			newLn, newMyAddr, _, err := node.AddHiddenService(ctx, ks.NetworkIdentityPrivKey())
			if err != nil {
				return "", err
			}
			go func() {
				if err := server.RunOnListener(ctx, newLn, registry, ks.IdentityPrivKey(), ks.MLKEMDecap(), knockCh, knownContactPubsFn, srvCfg); err != nil && ctx.Err() == nil {
					fmt.Fprintln(os.Stderr, i18n.T("cli.err_server", err))
				}
			}()
			return newMyAddr, nil
		}

		// Own local server address, used to connect to every room created/
		// reopened (client.New(lhost, portNum, ...), passed below as
		// LocalHost/LocalPort).
		lhost, lport, err := net.SplitHostPort(localAddr)
		if err != nil {
			netCleanup()
			fatal(i18n.T("cli.err_invalid_local_addr", err))
		}
		portNum, _ := strconv.Atoi(lport)

		// Contact list for /cnt-active and for matching incoming knocks
		contacts := convertContacts(ks.ContactsSnapshot(), addressFromPub)

		savedSnapshot := ks.SavedGroupsSnapshot()
		savedGroups := make([]tui.GroupInfo, 0, len(savedSnapshot))
		for _, sg := range savedSnapshot {
			members := make([]tui.GroupMember, len(sg.Members))
			for i, m := range sg.Members {
				members[i] = tui.GroupMember{Username: m.Username, IdentityPub: m.IdentityPub}
			}
			savedGroups = append(savedGroups, tui.GroupInfo{
				LocalName: sg.LocalName,
				GroupID:   sg.GroupID,
				Members:   members,
			})
		}

		// remote_nuke over the device channel, only while it runs (a real
		// identity is open).
		var remoteNukeFn func(targetID []byte, netPassword string) error
		var alertDoneFn func(targetID []byte) (bool, error)
		var detachFn func(id []byte, netPassword string) error
		if device != nil {
			remoteNukeFn = device.IssueRemoteNuke
			alertDoneFn = device.MarkAlertDone
			detachFn = device.DetachSibling
		}

		// Just a health check at startup (warns immediately if /sec-backup
		// won't work), the 24 words themselves aren't kept: GetBackupMnemonic
		// below recomputes them on demand, only after password verification,
		// and the TUI zeroes them as soon as the popup closes.
		if _, err := ks.Mnemonic(); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warn_mnemonic_failed", err))
			bootLog = append(bootLog, strings.TrimSpace(i18n.T("cli.warn_mnemonic_failed", err)))
		}

		// Nudge for a keystore with no DeviceLabel: without a name chosen
		// by the user, /sec-remote-nuke and /sec-devices would show only
		// this device's raw DeviceID, not a real blocker, but a
		// "nameless" device is hard to recognize if stolen. The wizard
		// asks for it on every new keystore (createIdentity in runWizard).
		if ks.DeviceLabel == "" {
			bootLog = append(bootLog, strings.TrimSpace(i18n.T("cli.hint_device_label_unset")))
		}

		nukeRequested, duressWipeRequested, clearAllRequested, err := tui.RunTUI(tui.TUIParams{
			Username:               ks.Username,
			Contacts:               contacts,
			BootLog:                bootLog,
			DialTor:                node.DialContext,
			CheckCircuits:          node.HasCircuits,
			HSPublished:            true, // AddHiddenService waits for HS_DESC UPLOADED before returning
			SenderKeyInterval:      senderKeyInterval,
			PendingSlotLimit:       pendingSlotLimit,
			MessageRetryDelay:      messageRetryDelay,
			PendingEscalationAge:   pendingEscalationAge,
			MessageTTL:             messageTTL,
			SenderKeyMessageBudget: senderKeyMessageBudget,
			GetBackupMnemonic:      ks.Mnemonic,
			IdentityQRFiles: func(format string) ([]tui.SavedFile, error) {
				return identityQRFiles(ks.Username, ks.IdentityPubKey(), ks.MLKEMPubBytes(), ks.MLDSAPubBytes(), format)
			},
			QRFountainTimeout:            cfg.QRFountainDisplayTimeoutDuration(),
			QRFrameDelay:                 cfg.QRFrameDelayDuration(),
			ActiveInterval:               cfg.ActiveDuration(),
			ActiveInitialDelay:           cfg.ActiveInitialDelayDuration(),
			ProbeContactsTimeout:         cfg.ProbeContactsTimeoutDuration(),
			ProbeRetryCount:              cfg.ProbeRetryCountOrDefault(),
			ProbeRetryDelay:              cfg.ProbeRetryDelayDuration(),
			TorProbeInterval:             cfg.TorProbeIntervalDuration(),
			TorProbeInitialDelay:         cfg.TorProbeInitialDelayDuration(),
			FileTransferMaxSizeMiB:       cfg.FileTransferMaxSizeMiBOrDefault(),
			FileWarpChunkSizeKiB:         cfg.FileWarpChunkSizeKiBOrDefault(),
			FileSlowChunkSizeKiB:         cfg.FileSlowChunkSizeKiBOrDefault(),
			FileSlowDelayMs:              int(cfg.FileSlowDelayDuration() / time.Millisecond),
			FileTransferOfferTimeout:     cfg.FileTransferOfferTimeoutDuration(),
			FileOfferBatchWindow:         cfg.FileOfferBatchWindowDuration(),
			FileWarpMaxInFlightChunks:    cfg.FileWarpMaxInFlightChunksOrDefault(),
			FileSlowMaxInFlightChunks:    cfg.FileSlowMaxInFlightChunksOrDefault(),
			FileTransferReconnectTimeout: cfg.FileTransferReconnectTimeoutDuration(),
			FileAcceptRetryInterval:      cfg.FileAcceptRetryIntervalDuration(),
			StrongCompressionEnabled:     cfg.StrongCompressionEnabled,
			WarmupInterval:               cfg.WarmupIntervalDuration(),
			WarmupInitialDelay:           cfg.WarmupInitialDelayDuration(),
			WarmupTimeout:                cfg.WarmupTimeoutDuration(),
			SelfKnockTimeout:             cfg.SelfKnockTimeoutDuration(),
			KnockHttpTimeout:             cfg.KnockHttpTimeoutDuration(),
			KnockRetryDelay:              cfg.KnockRetryDelayDuration(),
			InviteTimeout:                cfg.InviteTimeoutDuration(),
			IsolatedDialer: func(ctx context.Context, token string) func(context.Context, string, string) (net.Conn, error) {
				dialFn, err := node.DialerForToken(ctx, token)
				if err != nil {
					return node.DialContext // fallback to the generic dialer
				}
				return dialFn
			},
			KnockCh:        knockCh,
			SysLockCh:      sysLockCh,
			USBNukeCh:      usbNukeCh,
			TorLogCh:       node.LogCh(),
			NetworkName:    netName,
			MyAddr:         myAddr,
			AddressFromPub: addressFromPub,
			MyIdentityPub:  ks.IdentityPubKey(),
			MyMLKEMPub:     ks.MLKEMPubBytes(),
			LocalHost:      lhost,
			LocalPort:      portNum,
			// RoomRegistry.AddSecret/ReplaceSecret take a resolver, never an
			// already-resolved key pair, tui.go builds it
			// (model.relKeysResolver) around ResolveRelKeysForDevice below,
			// which just exposes ks.RelKeysForDevice: re-read on every
			// handshake verification, never cached, so a relationship
			// rotation (local or peer's) is reflected immediately with no
			// need for any explicit refresh.
			AddRoom: func(roomID string, secret []byte, label string, identityPub ed25519.PublicKey, devicePub []byte, resolveKeys func() (shared.RelPeerKey, shared.RelSigningKey, bool)) {
				registry.AddSecret(roomID, secret, label, identityPub, devicePub, resolveKeys)
			},
			ReplaceRoomSecret: func(roomID string, oldSecret, newSecret []byte, label string, identityPub ed25519.PublicKey, devicePub []byte, resolveKeys func() (shared.RelPeerKey, shared.RelSigningKey, bool)) {
				registry.ReplaceSecret(roomID, oldSecret, newSecret, label, identityPub, devicePub, resolveKeys)
			},
			ResolveRelKeysForDevice: ks.RelKeysForDevice,
			BanMember: func(roomID string, secret []byte, userID string) bool {
				registry.RemoveSecret(roomID, secret)
				return registry.KickMember(roomID, userID)
			},
			SavedGroups: savedGroups,
			SaveGroup: func(g tui.GroupInfo) error {
				members := make([]keystore.SavedGroupMember, len(g.Members))
				for i, m := range g.Members {
					members[i] = keystore.SavedGroupMember{Username: m.Username, IdentityPub: m.IdentityPub}
				}
				ks.AddSavedGroup(keystore.SavedGroup{
					LocalName: g.LocalName,
					GroupID:   g.GroupID,
					Members:   members,
				})
				return session.SaveSlot(ksPath)
			},
			OnContactDevicePub: func(contactPub []byte, devicePub []byte) error {
				old, ok := ks.GetContactByPub(contactPub)
				if !ok {
					return nil
				}
				if bytes.Equal(old.KnownDevicePub, devicePub) {
					return nil // already up to date
				}
				ks.UpdateContactByPub(old.IdentityPub, func(c *keystore.Contact) { c.KnownDevicePub = devicePub })
				return session.SaveSlot(ksPath)
			},
			DeleteContact: func(pub []byte) error {
				idx := -1
				for i, c := range ks.ContactsSnapshot() {
					if bytes.Equal(c.IdentityPub, pub) {
						idx = i
						break
					}
				}
				if idx == -1 {
					return nil // already gone, not an error
				}
				ks.RecordContactDeletion(pub)
				if ks.IsDuress {
					if err := session.EmptyPlainContact(idx); err != nil {
						return err
					}
					return session.SaveSlot(ksPath)
				}
				duressIdx, duressKi, duressPlain, hadMirror, err := session.EmptyMirroredContact(idx)
				if err != nil {
					return err
				}
				if !hadMirror {
					return session.SaveSlot(ksPath)
				}
				return session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
			},
			DeleteGroup: func(nameOrID string) error {
				if !ks.DeleteSavedGroup(nameOrID) {
					return nil
				}
				return session.SaveSlot(ksPath)
			},
			AddContact: func(username, localName string, identityPub, mlkemPub, mldsaPub []byte, introducedBy string, introducedByPub []byte) (shared.RelSigningKey, shared.RelSigningKey, error) {
				// Generates the two per-contact relationship keys
				// (IdentityKey/ContentKey) toward this new contact
				// IMMEDIATELY. Their counterparts (PeerRel*) stay empty until
				// they arrive via the rel_init/rel_init_ack cycle (tui.go),
				// not here. No peer device is known yet at this point: the
				// entry lives under the placeholder key "" (see
				// tui.RelKeyUpdate) until applyRelInit promotes it to the
				// real DevicePub of the first device that responds,
				// per-device model.
				identKey, err := shared.GenerateRelSigningKey()
				if err != nil {
					return shared.RelSigningKey{}, shared.RelSigningKey{}, err
				}
				contentKey, err := shared.GenerateRelSigningKey()
				if err != nil {
					return shared.RelSigningKey{}, shared.RelSigningKey{}, err
				}
				real := keystore.Contact{
					Username:        username,
					LocalName:       localName,
					IdentityPub:     identityPub,
					MLKEMPub:        mlkemPub,
					MLDSAPub:        mldsaPub,
					IntroducedBy:    introducedBy,
					IntroducedByPub: introducedByPub,
					Devices: map[string]*keystore.DeviceRelation{
						"": {
							RelIdentityPriv:      identKey.Priv,
							RelIdentityMLKEMPriv: identKey.MLKEMSeed,
							RelIdentityMLDSAPriv: identKey.MLDSASeed,
							RelContentPriv:       contentKey.Priv,
							RelContentMLKEMPriv:  contentKey.MLKEMSeed,
							RelContentMLDSAPriv:  contentKey.MLDSASeed,
						},
					},
				}
				if ks.IsDuress {
					if _, _, _, err := session.AddPlainContacts([]keystore.Contact{real}, nil); err != nil {
						return shared.RelSigningKey{}, shared.RelSigningKey{}, err
					}
					if err := session.SaveSlot(ksPath); err != nil {
						return shared.RelSigningKey{}, shared.RelSigningKey{}, err
					}
					return identKey, contentKey, nil
				}
				_, _, _, duressIdx, duressKi, duressPlain, err := session.AddMirroredContacts([]keystore.Contact{real}, nil, func(existingFirstNames map[string]bool) keystore.Contact {
					return buildFakeContact(cfg, existingFirstNames)
				})
				if err != nil {
					return shared.RelSigningKey{}, shared.RelSigningKey{}, err
				}
				if err := session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain); err != nil {
					return shared.RelSigningKey{}, shared.RelSigningKey{}, err
				}
				return identKey, contentKey, nil
			},
			UpdateContactRelKeys: func(pub []byte, upd tui.RelKeyUpdate) error {
				found := ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
					if c.Devices == nil {
						c.Devices = map[string]*keystore.DeviceRelation{}
					}
					key := string(upd.DevicePub)
					if upd.PromoteFromPlaceholder {
						if ph, ok := c.Devices[""]; ok {
							delete(c.Devices, "")
							c.Devices[key] = ph
						}
					}
					dev, ok := c.Devices[key]
					if !ok {
						dev = &keystore.DeviceRelation{}
						c.Devices[key] = dev
					}
					if len(upd.RelIdentityPriv) > 0 {
						dev.RelIdentityPriv = upd.RelIdentityPriv
					}
					if len(upd.RelIdentityMLKEMPriv) > 0 {
						dev.RelIdentityMLKEMPriv = upd.RelIdentityMLKEMPriv
					}
					if len(upd.RelIdentityMLDSAPriv) > 0 {
						dev.RelIdentityMLDSAPriv = upd.RelIdentityMLDSAPriv
					}
					if len(upd.PeerRelIdentityPub) > 0 {
						dev.PeerRelIdentityPub = upd.PeerRelIdentityPub
					}
					if len(upd.PeerRelIdentityMLKEMPub) > 0 {
						dev.PeerRelIdentityMLKEMPub = upd.PeerRelIdentityMLKEMPub
					}
					if len(upd.PeerRelIdentityMLDSAPub) > 0 {
						dev.PeerRelIdentityMLDSAPub = upd.PeerRelIdentityMLDSAPub
					}
					if len(upd.RelContentPriv) > 0 {
						dev.RelContentPriv = upd.RelContentPriv
					}
					if len(upd.RelContentMLKEMPriv) > 0 {
						dev.RelContentMLKEMPriv = upd.RelContentMLKEMPriv
					}
					if len(upd.RelContentMLDSAPriv) > 0 {
						dev.RelContentMLDSAPriv = upd.RelContentMLDSAPriv
					}
					if len(upd.PeerRelContentPub) > 0 {
						dev.PeerRelContentPub = upd.PeerRelContentPub
					}
					if len(upd.PeerRelContentMLKEMPub) > 0 {
						dev.PeerRelContentMLKEMPub = upd.PeerRelContentMLKEMPub
					}
					if len(upd.PeerRelContentMLDSAPub) > 0 {
						dev.PeerRelContentMLDSAPub = upd.PeerRelContentMLDSAPub
					}
					if upd.Address != "" {
						dev.Address = upd.Address
					}
					if upd.RelIdentityConfirmedByPeer {
						dev.RelIdentityConfirmedByPeer = true
					}
					if upd.RelContentConfirmedByPeer {
						dev.RelContentConfirmedByPeer = true
					}
				})
				if !found {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
			// ResetRelInitConfirmed: the only way to bring
			// RelIdentityConfirmedByPeer/RelContentConfirmedByPeer back to
			// false, UpdateContactRelKeys/RelKeyUpdate above only ever turn
			// them on (together), never off, by design. which
			// ("identity"|"content") picks the flag relevant to the observed
			// self-heal case: a handshake that always fails with "invalid
			// signature" against an otherwise reachable host
			// (case roomErrMsg/client.ErrInvalidServerSig, tui.go) is an
			// Identity problem; a CONTENT signature verification that never
			// checks out (messages/files) is a Content problem, resetting
			// only the relevant one avoids also blocking
			// ReadyDevices()/invites over an issue isolated to the other key.
			// devicePub identifies the exact device; empty or non-matching
			// falls back to Contact.SoleDevice().
			ResetRelInitConfirmed: func(pub, devicePub []byte, which string) error {
				var devErr error
				found := ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
					dev, ok := c.DeviceByPub(devicePub)
					if !ok {
						dev, ok = c.SoleDevice()
					}
					if !ok {
						devErr = errors.New(i18n.T("keystore.err_rel_rotation_ambiguous_device"))
						return
					}
					if which == "content" {
						dev.RelContentConfirmedByPeer = false
					} else {
						dev.RelIdentityConfirmedByPeer = false
					}
				})
				if !found {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				if devErr != nil {
					return devErr
				}
				return session.SaveSlot(ksPath)
			},
			// SetPendingRelKeys records a relationship-key conflict (TrustDanger)
			// see tui.applyRelInit. pending.DevicePub identifies the exact
			// entry in conflict, never the placeholder "" (a conflict only
			// happens on an already-confirmed device, see RelKeyUpdate).
			SetPendingRelKeys: func(pub []byte, pending tui.PendingRelKeys) error {
				devFound := false
				ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
					dev, ok := c.Devices[string(pending.DevicePub)]
					if !ok {
						return
					}
					devFound = true
					dev.PendingPeerRelIdentityPub = pending.IdentityPub
					dev.PendingPeerRelIdentityMLKEMPub = pending.IdentityMLKEMPub
					dev.PendingPeerRelIdentityMLDSAPub = pending.IdentityMLDSAPub
					dev.PendingPeerRelContentPub = pending.ContentPub
					dev.PendingPeerRelContentMLKEMPub = pending.ContentMLKEMPub
					dev.PendingPeerRelContentMLDSAPub = pending.ContentMLDSAPub
				})
				if !devFound {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
			// ConfirmPendingRelKeys closes the conflict above after the user's
			// explicit out-of-band confirmation (/sec-verify), see
			// keystore.ConfirmPendingRelKeys.
			ConfirmPendingRelKeys: func(pub []byte) bool {
				if !ks.ConfirmPendingRelKeys(pub) {
					return false
				}
				_ = session.SaveSlot(ksPath)
				return true
			},
			// PromoteEphemeralContact persists a real Contact starting from an
			// ephemeral relationship already established and promoted by both
			// sides (see tui.finalizePromotion), unlike AddContact it
			// generates no new key: myIdentKey/myContentKey and the peer's
			// pubkeys are already the ones exchanged in the room's ephemeral
			// bootstrap, only written to disk here. The peer's device is
			// never known in this flow (room ephemeral bootstrap, no
			// DevicePub exchange), the entry lives under the placeholder key
			// "" as with AddContact, promoted to the real DevicePub by the
			// first real rel_init/rel_init_ack that follows (the same
			// treatment as a contact added from scratch).
			PromoteEphemeralContact: func(username string, transportPub, transportMLKEMPub, transportMLDSAPub []byte, myIdentKey, myContentKey shared.RelSigningKey, peerIdent shared.RelPeerKey, peerIdentMLKEMPub []byte, peerContent shared.RelPeerKey, peerContentMLKEMPub []byte) error {
				ks.AddContact(keystore.Contact{
					Username:    username,
					IdentityPub: transportPub,
					MLKEMPub:    transportMLKEMPub,
					MLDSAPub:    transportMLDSAPub,
					Devices: map[string]*keystore.DeviceRelation{
						"": {
							RelIdentityPriv:         myIdentKey.Priv,
							RelIdentityMLKEMPriv:    myIdentKey.MLKEMSeed,
							RelIdentityMLDSAPriv:    myIdentKey.MLDSASeed,
							PeerRelIdentityPub:      peerIdent.Pub,
							PeerRelIdentityMLKEMPub: peerIdentMLKEMPub,
							PeerRelIdentityMLDSAPub: peerIdent.MLDSAPub,
							RelContentPriv:          myContentKey.Priv,
							RelContentMLKEMPriv:     myContentKey.MLKEMSeed,
							RelContentMLDSAPriv:     myContentKey.MLDSASeed,
							PeerRelContentPub:       peerContent.Pub,
							PeerRelContentMLKEMPub:  peerContentMLKEMPub,
							PeerRelContentMLDSAPub:  peerContent.MLDSAPub,
						},
					},
				})
				return session.SaveSlot(ksPath)
			},
			StartRelIdentityRotationByPub: func(pub []byte) (map[string]shared.RelSigningKey, error) {
				if err := devicenet.CheckRotationQuorum(device, session); err != nil {
					return nil, err
				}
				rotated, err := ks.StartRelIdentityRotationByPub(pub)
				if err != nil {
					return nil, err
				}
				c, ok := ks.GetContactByPub(pub)
				if !ok {
					return nil, errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				keys := make(map[string]shared.RelSigningKey, len(rotated))
				for _, devKey := range rotated {
					dev := c.Devices[devKey]
					if dev == nil {
						continue
					}
					keys[devKey] = shared.RelSigningKey{Priv: dev.RelIdentityPriv, MLKEMSeed: dev.RelIdentityMLKEMPriv, MLDSASeed: dev.RelIdentityMLDSAPriv}
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return nil, err
				}
				return keys, nil
			},
			StartRelContentRotationByPub: func(pub []byte) (map[string]shared.RelSigningKey, error) {
				if err := devicenet.CheckRotationQuorum(device, session); err != nil {
					return nil, err
				}
				rotated, err := ks.StartRelContentRotationByPub(pub)
				if err != nil {
					return nil, err
				}
				c, ok := ks.GetContactByPub(pub)
				if !ok {
					return nil, errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				keys := make(map[string]shared.RelSigningKey, len(rotated))
				for _, devKey := range rotated {
					dev := c.Devices[devKey]
					if dev == nil {
						continue
					}
					keys[devKey] = shared.RelSigningKey{Priv: dev.RelContentPriv, MLKEMSeed: dev.RelContentMLKEMPriv, MLDSASeed: dev.RelContentMLDSAPriv}
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return nil, err
				}
				return keys, nil
			},
			MarkRelRotationConfirmed: func(pub, devicePub []byte, which string) bool {
				var ok bool
				if which == "identity" {
					ok = ks.MarkRelIdentityConfirmed(pub, devicePub)
				} else {
					ok = ks.MarkRelContentConfirmed(pub, devicePub)
				}
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			MarkDeviceRevoked: func(pub, devicePub []byte, revokeIdentity, revokeContent bool) bool {
				ok := ks.MarkDeviceRevoked(pub, devicePub, revokeIdentity, revokeContent)
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			AckSiblingRevocation: func(pub, peerDevicePub []byte) bool {
				ok := ks.AckSiblingRevocation(pub, peerDevicePub)
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			IsDeviceNuked: ks.IsDeviceNuked,
			UpdateContactLocalName: func(pub []byte, localName string) error {
				if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) { c.LocalName = localName }) {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
			// KeystorePassword exposed as password_identity only, the
			// file-level password (session.PasswordFile) stays constant
			// for the whole session and is never surfaced here; the TUI's
			// lock check compares against password_identity only.
			KeystorePassword: session.PasswordIdentity,
			ChangePassword: func(oldPwd, newPwd string) error {
				// Verifies oldPwd against the ALREADY-unlocked slot (no
				// password is cached separately, see
				// UnlockedSlot.VerifyPasswordIdentity), then re-wraps K_i
				// under the new combination, the content itself is never
				// touched.
				if !session.VerifyPasswordIdentity(oldPwd) {
					return errors.New(i18n.T("cli.err_wrong_current_password"))
				}
				if !session.PasswordIdentityAvailable(newPwd) {
					return errors.New(i18n.T("keystore.err_identity_password_collision"))
				}
				if err := session.RewrapOwnSlot(session.PasswordFile, newPwd); err != nil {
					return err
				}
				return session.SaveSlot(ksPath)
			},
			SetDuress: func(newPwd string) error {
				// The shared duress identity always exists structurally in
				// the N-slot format, it can't be removed, only its own
				// password_identity can change. Reached via K_i_duress
				// (session.Identity.DuressAccess), never duress's own OLD
				// password, which this session doesn't need to know.
				if newPwd == "" {
					return errors.New(i18n.T("wizard.err_empty_duress_password"))
				}
				if !session.PasswordIdentityAvailable(newPwd) {
					return errors.New(i18n.T("keystore.err_identity_password_collision"))
				}
				if err := session.RewrapDuress(newPwd); err != nil {
					return err
				}
				return session.SaveSlot(ksPath)
			},
			SetLockSecret: func(secret string, isPIN bool, duressMarker string, duressPosition int) error {
				ks.SetLockSecret(secret, isPIN, duressMarker, duressPosition)
				return session.SaveSlot(ksPath)
			},
			CheckLockSecret: func(candidate string) keystore.LockCheckResult {
				return ks.CheckLockSecret(candidate)
			},
			CheckDuressPassword: func(candidate string) bool {
				return session.CandidateIsDuressPassword(candidate)
			},
			InterfaceLockTimeout: currentCfg().InterfaceLockTimeoutDuration(),
			SaveInterfaceLockTimeout: func(d time.Duration) error {
				return updateCfg(func(c *config.Config) error {
					c.InterfaceLockTimeout = d.String()
					return nil
				})
			},
			TimeNukeTimeout: currentCfg().TimeNukeTimeoutDuration(),
			SaveTimeNukeTimeout: func(d time.Duration) error {
				return updateCfg(func(c *config.Config) error {
					c.TimeNukeTimeout = d.String()
					return nil
				})
			},
			Settings: currentCfg,
			SetSetting: func(name, value string) error {
				if err := updateCfg(func(c *config.Config) error {
					return c.SetParam(name, value)
				}); err != nil {
					return err
				}
				// The language is read before the login, from the
				// plaintext config.json, never from the encrypted section.
				if name == "lang" {
					return config.SaveClear(cfgPath, currentCfg().Lang)
				}
				return nil
			},
			ResetSettings: func() error {
				def := config.Default()
				if err := updateCfg(func(c *config.Config) error {
					*c = def
					return nil
				}); err != nil {
					return err
				}
				return config.SaveClear(cfgPath, def.Lang)
			},
			FlushContactsActivity: func(acks, seen map[string]time.Time) error {
				changed := ks.UpdateContactsLastAck(acks)
				changed = ks.UpdateContactsLastSeen(seen) || changed
				if !changed {
					return nil
				}
				return session.SaveSlot(ksPath)
			},
			DHTagFn: func(peerPub ed25519.PublicKey) ([]byte, error) {
				return shared.KnockDHTag(ks.IdentityPrivKey(), peerPub)
			},
			DHTagFnOld: func(peerPub ed25519.PublicKey) ([]byte, error) {
				priv := ks.OldIdentityPrivKeyForRotation()
				if priv == nil {
					priv = ks.IdentityPrivKey()
				}
				return shared.KnockDHTag(priv, peerPub)
			},
			SignRelBootstrap: func(identityPub, contentPub, devicePub ed25519.PublicKey, username, ts string) []byte {
				return shared.SignRelBootstrap(ks.IdentityPrivKey(), identityPub, contentPub, devicePub, username, ts)
			},
			SignRelBootstrapMLDSA: func(identityPub, contentPub, devicePub ed25519.PublicKey, username, ts string) []byte {
				return shared.SignRelBootstrapMLDSA(ks.MLDSAKey, identityPub, contentPub, devicePub, username, ts)
			},
			MyDevicePub: ks.DevicePubKey(),
			SignDeviceSig: func(ciphertext []byte, ts string) []byte {
				return shared.SignDeviceSig(ks.DevicePrivKey(), string(ciphertext), ts)
			},
			SignPQCSig: func(ciphertext []byte, ts string) []byte {
				return shared.SignPQCSig(ks.MLDSAPrivKey(), string(ciphertext), ts)
			},
			MyDeviceID:   ks.DeviceID,
			KnownDevices: func() []tui.DeviceRecordInfo { return convertDeviceRecords(ks.KnownDevicesSnapshot()) },
			SiblingDevices: func() []tui.SiblingInfo {
				d, ok := session.Devices()
				if !ok {
					return nil
				}
				out := make([]tui.SiblingInfo, 0, len(d.Siblings))
				for _, s := range d.Siblings {
					out = append(out, tui.SiblingInfo{DeviceID: s.DeviceID, Label: s.Label, LastSeen: s.LastSeen})
				}
				return out
			},
			RemoteNuke:               remoteNukeFn,
			DeviceNukeCh:             deviceNukeCh,
			RemoteNukeAckCh:          remoteNukeAckCh,
			OpenAlerts:               func() []tui.AlertInfo { return devicenet.OpenAlerts(session) },
			AlertDone:                alertDoneFn,
			AlertClosedCh:            alertClosedCh,
			StaleSiblingCh:           staleSiblingCh,
			DetachSibling:            detachFn,
			SiblingDetachedCh:        siblingDetachedCh,
			SiblingNoticeCh:          siblingNoticeCh,
			IdentityUpdatedCh:        identityUpdatedCh,
			AlertOpenedCh:            alertOpenedCh,
			NetworkIdentityPubFor:    ks.SiblingNetworkPub,
			OldNetworkIdentityPubFor: ks.OldSiblingNetworkPub,
			MyMLDSAPub:               ks.MLDSAPubBytes(),
			RootRotationPending:      ks.RootRotationPendingSnapshot,
			OldIdentityPub: func() ed25519.PublicKey {
				priv := ks.OldIdentityPrivKeyForRotation()
				if priv == nil {
					return nil
				}
				return priv.Public().(ed25519.PublicKey)
			},
			AckRootRotationContact: func(pub []byte) bool {
				ok := ks.AckRootRotationContact(pub)
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			AckRootRotationDevice: func(deviceID []byte) bool {
				ok := ks.AckRootRotationDevice(deviceID)
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			MaybeFinalizeRootRotation: func() {
				ks.MaybeFinalizeRootRotation()
				_ = session.SaveSlot(ksPath)
			},
			UpdateContactRootIdentity: func(pub []byte, newIdentityPub ed25519.PublicKey, newMLKEMPub, newMLDSAPub []byte) error {
				found := ks.UpdateContactByPub(pub, func(c *keystore.Contact) {
					// A device reachable at the old root-derived address
					// moves to the new one.
					oldAddr := addressFromPub(ed25519.PublicKey(c.IdentityPub))
					newAddr := addressFromPub(newIdentityPub)
					for _, dev := range c.Devices {
						if dev != nil && dev.Address == oldAddr {
							dev.Address = newAddr
						}
					}
					c.IdentityPub = []byte(newIdentityPub)
					if len(newMLKEMPub) > 0 {
						c.MLKEMPub = newMLKEMPub
					}
					if len(newMLDSAPub) > 0 {
						c.MLDSAPub = newMLDSAPub
					}
					c.Verified = false // the previous verification was for the old key
				})
				if !found {
					return nil
				}
				return session.SaveSlot(ksPath)
			},
			StartRootRotation: func() (ed25519.PublicKey, []byte, []byte, string, error) {
				if err := ks.StartRootRotation(); err != nil {
					return nil, nil, nil, "", err
				}
				newAddr, err := publishRootHiddenService()
				if err != nil {
					return nil, nil, nil, "", err
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return nil, nil, nil, "", err
				}
				return ks.IdentityPubKey(), ks.MLKEMPubBytes(), ks.MLDSAPubBytes(), newAddr, nil
			},
			AdoptRootRotation: func(newIdentityKey, newMLKEMKey, newMLDSAKey []byte) (string, error) {
				if err := ks.AdoptRootRotation(newIdentityKey, newMLKEMKey, newMLDSAKey); err != nil {
					return "", err
				}
				newAddr, err := publishRootHiddenService()
				if err != nil {
					return "", err
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return "", err
				}
				return newAddr, nil
			},
			BuildDeviceSyncRotationKnock: func(useOldKey bool, targetDeviceID []byte) (string, error) {
				priv := ks.IdentityPrivKey()
				if useOldKey {
					priv = ks.OldIdentityPrivKeyForRotation()
				}
				if priv == nil {
					return "", errors.New(i18n.T("cli.err_root_rotation_none"))
				}
				pub := priv.Public().(ed25519.PublicKey)
				tag, err := shared.KnockDHTag(priv, pub)
				if err != nil {
					return "", err
				}
				kp := shared.KnockPayload{
					Type:            "device_sync",
					FromUsername:    ks.Username,
					FromIdentityPub: pub,
					TargetDeviceID:  targetDeviceID,
					DeviceSync: &shared.DeviceSyncPayload{
						NewIdentityKey: []byte(ks.IdentityKey),
						NewMLKEMKey:    ks.MLKEMKey,
						NewMLDSAKey:    ks.MLDSAKey,
					},
				}
				return shared.EncryptKnockWithTag(pub, nil, kp, tag)
			},
			BuildDeviceSyncAckKnock: func(targetDeviceID []byte, includeSync bool) (string, error) {
				priv := ks.IdentityPrivKey()
				pub := priv.Public().(ed25519.PublicKey)
				tag, err := shared.KnockDHTag(priv, pub)
				if err != nil {
					return "", err
				}
				kp := shared.KnockPayload{
					Type:            "device_sync_ack",
					FromUsername:    ks.Username,
					FromIdentityPub: pub,
					TargetDeviceID:  targetDeviceID,
				}
				if includeSync {
					syncData, err := devicenet.DeviceSyncData(session)
					if err != nil {
						return "", err
					}
					kp.DeviceSync = &shared.DeviceSyncPayload{SyncData: syncData}
				}
				return shared.EncryptKnockWithTag(pub, nil, kp, tag)
			},
			ContactsSnapshot: func() []tui.ContactInfo {
				return convertContacts(ks.ContactsSnapshot(), addressFromPub)
			},
			MergeSyncedContacts: func(data []byte) ([]byte, error) {
				rows, joined, err := devicenet.MergeSyncData(session, ksPath, currentCfg(), data, func(j keystore.SiblingJoin) { siblingNotice(devicenet.SiblingJoinedLine(j)) })
				if joined && device != nil {
					device.Wake()
				}
				return rows, err
			},
			BuildContactTombstoneKnock: func(rows []byte) (string, error) {
				return devicenet.ContactTombstoneKnock(ks, rows)
			},
			ApplyContactTombstoneReplies: func(rows []byte) ([]byte, error) {
				var parsed []keystore.DeletedContact
				if err := json.Unmarshal(rows, &parsed); err != nil {
					return nil, err
				}
				return json.Marshal(devicenet.ApplyTombstoneReplies(session, ksPath, parsed))
			},
			BuildContactTombstoneAckKnock: func(acked []byte) (string, error) {
				return devicenet.ContactTombstoneAckKnock(ks, acked)
			},
			ConfirmContactTombstoneAcked: func(acked []byte, peerDeviceID []byte) {
				var parsed [][]byte
				if err := json.Unmarshal(acked, &parsed); err != nil {
					return
				}
				devicenet.ConfirmTombstoneAcked(session, ksPath, parsed, peerDeviceID)
			},
			ChangeNetPassword: func(oldPassword, newPassword string) error {
				if ks.IsDuress {
					return nil
				}
				if err := session.ChangeNetPassword(ksPath, oldPassword, newPassword); err != nil {
					return err
				}
				if labels := devicenet.SignSiblings(session, ksPath, newPassword); len(labels) > 0 {
					siblingNotice(devicenet.SiblingsSignedLine(labels))
					if device != nil {
						device.Wake()
					}
				}
				return nil
			},
			RunIndoorSync: func(ctx context.Context, netPassword string) error {
				return devicenet.RunIndoorSync(ctx, session, ksPath, cfg, netPassword, func(labels []string) {
					siblingNotice(devicenet.SiblingsSignedLine(labels))
				}, func() {
					if device != nil {
						device.Wake()
					}
				})
			},
			MyDeviceLabel: ks.DeviceLabel,
			SetDeviceLabel: func(label string) error {
				return session.SaveDeviceLabel(ksPath, label)
			},
			MarkContactVerifiedByPub: func(pub []byte) error {
				if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) { c.Verified = true }) {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
			MarkContactUnverifiedByPub: func(pub []byte) error {
				if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) { c.Verified = false }) {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
		})
		if err != nil {
			netCleanup()
			fatal(err.Error())
		}
		if clearAllRequested {
			// /sec-clear-all, confirmed in the TUI, unlike
			// nukeRequested/duressWipeRequested below, this terminates the
			// process: the keystore file itself must no longer exist
			// afterward, never just a swap to the duress identity.
			netCleanup()
			wipeConfigDir(ksPath)
			os.Exit(0)
		}
		if nukeRequested || duressWipeRequested {
			// This identity (ks, this iteration's session.Identity) may
			// ALREADY be the fittizio, a SECOND trigger (/sec-nukex, time,
			// lock-screen duress, remote_nuke) fired after an earlier one
			// already promoted this process. The earlier trigger left only
			// the fittizio slot in the file, so there is nothing left to
			// destroy or swap into. No-op, loop back into this same
			// session completely unchanged, printing nothing: an observer
			// must see no difference between a trigger that did something
			// and one that had nothing left to do.
			if ks.IsDuress {
				continue
			}
			// Same swap sequence for every trigger, /sec-nukex, the timed
			// nuke, remote_nuke on the TARGET side (nukeRequested), and a
			// duress secret recognized at the interface lock screen while
			// the session was already active (duressWipeRequested: the
			// TUI's own armDuressWipe already runs the same device-sync
			// fan-out as cmdNukeX before setting this flag, see
			// internal/client/tui/tui.go). The file is never deleted.
			//
			// Rescue pod: only when no sibling device hosts this
			// identity (HostedElsewhere), otherwise the siblings revoke
			// toward its contacts. Assembled and spawned WHILE ks is
			// still its pre-overwrite self (its real contacts), must
			// happen BEFORE OverwriteAllContacts below empties them.
			// node stays alive (never netCleanup() here): the whole
			// point of this loop is that Tor/I2P and this process never
			// stop. Covers only the identity this process ran with: the
			// other real identities in the file are closed and not
			// included here.
			// Self-alert: issued while the devices section is still
			// readable, delivered by the device channel after the
			// duress identity is published (fittizio up, self-alert,
			// device channel down).
			var selfAlertMsg devicenet.SelfAlert
			hasSelfAlert := false
			if device != nil {
				selfAlertMsg, hasSelfAlert = device.PrepareSelfAlert()
			}
			if exePath, err := os.Executable(); err == nil && !devicenet.HostedElsewhere(ks) {
				snap := keystore.BuildPodSnapshot([]*keystore.Keystore{ks}, func(pub []byte) string {
					return addressFromPub(ed25519.PublicKey(pub))
				}, node.ProxyAddr(), netKind, currentCfg().RevokeRetryLimitDuration())
				if len(snap.Targets) > 0 {
					client.Dbg("rescue pod: starting separate process for %d contact(s)", len(snap.Targets))
					if perr := spawnPod(exePath, []string{"__pod"}, nil, snap); perr != nil {
						client.Dbg("rescue pod: start failed: %v", perr)
					}
				}
			}
			runNukeOverwriteInPlace(session, ksPath)
			promoted, perr := session.PromoteDuress()
			if perr != nil {
				// Should never happen in practice, every real identity's
				// shared duress exists structurally in this slot format.
				// Safe fallback rather than looping with a broken
				// session: tear down and exit. The file itself was never
				// touched beyond the
				// overwrite above, so the next launch's ordinary login
				// still works correctly either way.
				netCleanup()
				os.Exit(0)
			}
			if deviceLn != nil {
				if hasSelfAlert {
					duressUp = make(chan struct{})
					go device.DeliverSelfAlert(ctx, duressUp, devicenet.DialTimeout, selfAlertMsg)
				} else {
					device.Stop()
				}
				device, deviceLn = nil, nil
			}
			session = promoted
			// This device's hidden service/server goroutine above is now
			// abandoned, not torn down, see the loop's own doc comment
			// above: never a new observable signal like an onion address
			// going dark. The loop republishes a NEW hidden service for
			// the promoted identity and runs the TUI again, on the SAME
			// node/ctx, no password prompt, no network restart.
			continue
		}
		netCleanup()
		return
	}
}

// ── first-run wizard ───────────────────────────────────────────────────────

// chooseLang asks for the interface language. It's the only text in the
// program that must stay literal in every supported language: the
// catalogs can't be consulted yet, since this very answer determines
// which one to use, each language name is written in that language
// itself (never translated).
func chooseLang() i18n.Lang {
	fmt.Println("Language / Lingua / Langue / Sprache / Idioma / Limbă / Язык:")
	fmt.Println("  1. English")
	fmt.Println("  2. Italiano")
	fmt.Println("  3. Français")
	fmt.Println("  4. Deutsch")
	fmt.Println("  5. Español")
	fmt.Println("  6. Română")
	fmt.Println("  7. Русский")
	fmt.Print("Choice / Scelta [1]: ")
	switch strings.TrimSpace(readLine()) {
	case "2":
		return i18n.LangIT
	case "3":
		return i18n.LangFR
	case "4":
		return i18n.LangDE
	case "5":
		return i18n.LangES
	case "6":
		return i18n.LangRO
	case "7":
		return i18n.LangRU
	default:
		return i18n.LangEN
	}
}

// zeroBytes overwrites b with zeros so the raw bytes read by
// term.ReadPassword don't stay in the heap beyond their use, doesn't
// eliminate the immutable copy made by string(b) (a Go limitation:
// strings can't be zeroed), but closes the exposure window of the
// original slice, the only one under direct control.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// promptNewKeystorePassword asks for a new password, promptKey picks
// the label shown (the file password or a specific identity's own
// password: the two are independent in the N-slot format, see
// unlockKeystoreSession), offering automatic generation of a secure
// passphrase (7 BIP-39 wordlist words, ~77 bits of entropy, see
// shared.GeneratePassphrase) as an alternative to manual typing. With
// manual typing it still shows a strength estimate after entry, purely
// informational: it doesn't block weak passwords, the real defense
// against offline brute-force remains Argon2id. Shared by the initial
// wizard, "neutrino add-identity" and "neutrino restore", the field
// itself is always the same generic "Password: " prompt, never specific
// to file/identity/duress: the caller prints its own intro line right
// before this is called, so the field never needs to repeat it.
func promptNewKeystorePassword() string {
	fmt.Print(i18n.T("wizard.passphrase_offer_prompt"))
	if strings.ToLower(strings.TrimSpace(readLine())) == i18n.T("common.yes") {
		words, err := shared.GeneratePassphrase(7)
		if err != nil {
			fatal(i18n.T("wizard.err_passphrase_gen", err))
		}
		fmt.Println()
		fmt.Println(i18n.T("wizard.passphrase_generated_header"))
		fmt.Println()
		fmt.Println("  " + words)
		fmt.Println()
		fmt.Print(i18n.T("wizard.passphrase_confirm_written"))
		readLine()
		fmt.Println()
		return words
	}

	for {
		fmt.Print(i18n.T("wizard.password_prompt"))
		pwd1, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		if len(pwd1) == 0 {
			printRetryError(i18n.T("wizard.err_empty_password"))
			continue
		}
		fmt.Print(i18n.T("wizard.password_strength", shared.PasswordStrength(string(pwd1)).Label()))

		fmt.Print(i18n.T("common.password_confirm_prompt"))
		pwd2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		mismatch := string(pwd1) != string(pwd2)
		zeroBytes(pwd2)
		if mismatch {
			zeroBytes(pwd1)
			printRetryError(i18n.T("common.err_passwords_mismatch"))
			continue
		}
		result := string(pwd1)
		zeroBytes(pwd1)
		return result
	}
}

// promptDuressSetup sets up the shared decoy identity, mandatory in
// the N-slot keystore format, never optional (a file always has
// exactly one duress identity, structurally). Asks for a username (the
// decoy is in every respect a second real identity, own name included)
// and its own password_identity, which
// must differ from the real one just chosen in this same wizard,
// otherwise the same combination would always open the same identity
// and duress could never be reached.
func promptDuressSetup(realPasswordIdentity string) (duressUsername, duressPasswordIdentity string) {
	fmt.Println()
	fmt.Println(i18n.T("wizard.duress_intro"))

	for duressUsername == "" {
		duressUsername = prompt(i18n.T("wizard.duress_username_prompt"))
		if duressUsername == "" {
			printRetryError(i18n.T("wizard.err_username_required"))
		}
	}

	for {
		fmt.Print(i18n.T("wizard.password_prompt"))
		pwd1, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		if len(pwd1) == 0 {
			printRetryError(i18n.T("wizard.err_empty_duress_password"))
			continue
		}
		if string(pwd1) == realPasswordIdentity {
			zeroBytes(pwd1)
			printRetryError(i18n.T("wizard.err_duress_same_as_real"))
			continue
		}
		fmt.Print(i18n.T("wizard.password_strength", shared.PasswordStrength(string(pwd1)).Label()))

		fmt.Print(i18n.T("common.password_confirm_prompt"))
		pwd2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		mismatch := string(pwd1) != string(pwd2)
		zeroBytes(pwd2)
		if mismatch {
			zeroBytes(pwd1)
			printRetryError(i18n.T("common.err_passwords_mismatch"))
			continue
		}
		duressPasswordIdentity = string(pwd1)
		zeroBytes(pwd1)
		return duressUsername, duressPasswordIdentity
	}
}

// promptNetPassword asks for the new device network password, refused
// while equal to one of others (the file, identity and duress
// passwords).
func promptNetPassword(others ...string) string {
	fmt.Println()
	fmt.Println(i18n.T("wizard.net_password_intro"))
	for {
		fmt.Print(i18n.T("wizard.password_prompt"))
		pwd1, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		if len(pwd1) == 0 {
			printRetryError(i18n.T("wizard.err_empty_net_password"))
			continue
		}
		reused := false
		for _, o := range others {
			if string(pwd1) == o {
				reused = true
			}
		}
		if reused {
			zeroBytes(pwd1)
			printRetryError(i18n.T("keystore.err_net_password_reused"))
			continue
		}
		fmt.Print(i18n.T("wizard.password_strength", shared.PasswordStrength(string(pwd1)).Label()))
		fmt.Print(i18n.T("common.password_confirm_prompt"))
		pwd2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		mismatch := string(pwd1) != string(pwd2)
		zeroBytes(pwd2)
		if mismatch {
			zeroBytes(pwd1)
			printRetryError(i18n.T("common.err_passwords_mismatch"))
			continue
		}
		pwd := string(pwd1)
		zeroBytes(pwd1)
		return pwd
	}
}

func runWizard(ksPath, cfgPath string) (*keystore.UnlockedSlot, config.Config) {
	lang := chooseLang()
	i18n.SetActive(lang)

	fmt.Println(i18n.T("wizard.welcome"))
	fmt.Println(i18n.T("wizard.intro"))
	fmt.Println()

	username := prompt(i18n.T("wizard.username_prompt"))
	if username == "" {
		fatal(i18n.T("wizard.err_username_required"))
	}

	fmt.Println()
	fmt.Println(i18n.T("wizard.file_password_intro"))
	passwordFile := promptNewKeystorePassword()

	fmt.Println()
	fmt.Println(i18n.T("wizard.identity_password_intro"))
	passwordIdentity := promptNewKeystorePassword()

	duressUsername, duressPasswordIdentity := promptDuressSetup(passwordIdentity)
	netPassword := promptNetPassword(passwordFile, passwordIdentity, duressPasswordIdentity)

	ks, err := createIdentity(username)
	if err != nil {
		fatal(err.Error())
	}

	// Device name, asked ONLY here, at file creation (never from
	// add-identity, which adds an identity to the SAME device, never a
	// new one). Without a name chosen by the user, a device's only
	// identifier is its DeviceID (16 random bytes): impossible to tell
	// "Galaxy S22" from "work laptop" apart at a glance among known
	// devices, see Keystore.DeviceLabel.
	hostname, _ := os.Hostname()
	defaultLabel := hostname
	if defaultLabel == "" {
		defaultLabel = i18n.T("wizard.device_label_default_fallback")
	}
	deviceLabel := prompt(fmt.Sprintf(i18n.T("wizard.device_label_prompt"), defaultLabel))
	if deviceLabel == "" {
		deviceLabel = defaultLabel
	}
	return createKeystoreFile(ksPath, cfgPath, lang, ks, deviceLabel, duressUsername, passwordFile, passwordIdentity, duressPasswordIdentity, netPassword)
}

// createKeystoreFile writes a brand-new keystore file holding ks plus
// the mandatory duress identity, and the initial config, the last
// step of the first-run wizard, shared with agent mode (which supplies
// the same inputs without a terminal).
func createKeystoreFile(ksPath, cfgPath string, lang i18n.Lang, ks *keystore.Keystore, deviceLabel, duressUsername, passwordFile, passwordIdentity, duressPasswordIdentity, netPassword string) (*keystore.UnlockedSlot, config.Config) {
	ks.SetDeviceLabel(deviceLabel)

	// keystore.New directly, not createIdentity: the decoy identity is
	// never meant to publish its own QR/public key during the wizard,
	// it only matters once reached.
	duress, err := keystore.New(duressUsername)
	if err != nil {
		fatal(i18n.T("wizard.err_identity_key", err))
	}
	duress.SetDeviceLabel(deviceLabel)

	cfg := config.Default()
	cfg.Lang = string(lang)
	session, err := keystore.CreateFile(ksPath, passwordFile, passwordIdentity, duressPasswordIdentity, netPassword, ks, duress, mustMarshalSettings(cfg))
	if err != nil {
		fatal(i18n.T("wizard.err_save_keystore", err))
	}
	if err := config.SaveClear(cfgPath, cfg.Lang); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("wizard.warn_save_config", err))
	} else {
		fmt.Print(i18n.T("wizard.config_saved", cfgPath))
	}
	fmt.Print(i18n.T("wizard.keystore_saved", ksPath))
	return session, cfg
}

// createIdentity creates a single identity (keys included), shared between
// the first-run wizard and "neutrino add-identity". The caller has already
// chosen/validated the username. No QR is written: the identity is
// shared later from inside Neutrino (/cnt-show-qr), into a folder the user
// picks.
func createIdentity(username string) (*keystore.Keystore, error) {
	ks, err := keystore.New(username)
	if err != nil {
		return nil, errors.New(i18n.T("wizard.err_identity_key", err))
	}
	fmt.Println()
	fmt.Print(i18n.T("wizard.show_qr_hint"))
	return ks, nil
}

// ── unlock keystore ─────────────────────────────────────────────────────────

// unlockKeystoreSession asks for the two-password combination (file +
// identity) and tries
// it against every slot in ksPath's container (keystore.LoadAndUnlock)
// whichever slot answers IS the identity for this session, real or
// the shared duress one: no separate "wrong password vs. duress
// detected" branch, by design (see slots.go, unwrapKi).
// The moment the matched slot recognizes itself as duress
// (session.Identity.IsDuress), EVERY other slot in the container,
// every real identity, any pre-existing noise, all of it, is
// overwritten in place with fresh random bytes (ObliterateOtherSlots)
// and the container is written back to disk before this function even
// returns: synchronous and immediate, so a kill right after login still
// leaves the destruction already committed. This never needs any other
// slot's password, see slot_obliterate.go. A non-matching combination
// exits via fatal() with the exact same message as any other open
// failure, never distinguishable from "this is the duress password".
func unlockKeystoreSession(ksPath string) *keystore.UnlockedSlot {
	fmt.Print(i18n.T("cli.password_file_prompt"))
	pwdFileBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	pwdFile := string(pwdFileBytes)
	zeroBytes(pwdFileBytes)

	fmt.Print(i18n.T("cli.password_identity_prompt"))
	pwdIdentityBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	pwdIdentity := string(pwdIdentityBytes)
	zeroBytes(pwdIdentityBytes)

	return openKeystoreSession(ksPath, pwdFile, pwdIdentity)
}

// openKeystoreSession tries the password combination against ksPath
// and, if the matched slot is the duress identity, obliterates every
// other slot before returning, see unlockKeystoreSession. Shared with
// agent mode, which supplies the passwords without a terminal.
func openKeystoreSession(ksPath, pwdFile, pwdIdentity string) *keystore.UnlockedSlot {
	session, ok, err := keystore.LoadAndUnlock(ksPath, pwdFile, pwdIdentity)
	if err != nil {
		fatal(i18n.T("cli.err_open_keystore", err))
	}
	if !ok {
		fatal(i18n.T("cli.err_open_keystore", errors.New(i18n.T("keystore.err_wrong_password"))))
	}

	if session.Identity.IsDuress {
		_ = session.ObliterateOtherSlotsAndWrite(ksPath)
	}

	return session
}

// ── add-identity ─────────────────────────────────────────────────────────────

// runAddIdentity creates a new real identity in the SAME file, under
// its own new password_identity (same password_file as the session
// used to unlock), consumes one pending noise slot and lets 2 new
// ones replace it. It never requires knowing any OTHER identity's
// password: each identity is independently encrypted, this call only
// ever touches the file's slot pool in the devices section and the
// brand-new identity's slot.
func runAddIdentity() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_no_keystore_yet"))
	}

	session := unlockKeystoreSession(ksPath)

	username := prompt(i18n.T("wizard.username_prompt"))
	if username == "" {
		fatal(i18n.T("wizard.err_username_required"))
	}

	newKs, err := createIdentity(username)
	if err != nil {
		fatal(err.Error())
	}

	fmt.Println()
	fmt.Println(i18n.T("wizard.identity_password_intro"))
	newPasswordIdentity := promptNewKeystorePassword()
	if !session.PasswordIdentityAvailable(newPasswordIdentity) {
		fatal(i18n.T("keystore.err_identity_password_collision"))
	}

	if _, _, err := session.AddRealIdentity(newPasswordIdentity, newKs); err != nil {
		fatal(err.Error())
	}
	if err := session.SaveSlot(ksPath); err != nil {
		fatal(i18n.T("wizard.err_save_keystore", err))
	}
	fmt.Print(i18n.T("cli.identity_added", username))
}

// ── helpers ──────────────────────────────────────────────────────────────────

func configPath(ksPath string) string {
	return filepath.Join(filepath.Dir(ksPath), "config.json")
}

// sessionSettings returns the settings of session's file: every value
// from the keystore's encrypted settings section, lang from the
// plaintext config.json at cfgPath. Falls back to the defaults (with a
// warning) if the section cannot be read.
func sessionSettings(session *keystore.UnlockedSlot, cfgPath string) config.Config {
	lang := config.LoadLang(cfgPath)
	raw, err := session.Settings()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn_invalid_config", err))
		cfg, _ := config.Unmarshal(nil, lang)
		return cfg
	}
	cfg, err := config.Unmarshal(raw, lang)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn_invalid_config", err))
	}
	return cfg
}

// saveSessionSettings writes cfg into the keystore's encrypted settings
// section (lang excluded, it lives only in config.json).
func saveSessionSettings(session *keystore.UnlockedSlot, ksPath string, cfg config.Config) error {
	raw, err := config.Marshal(cfg)
	if err != nil {
		return err
	}
	return session.SaveSettings(ksPath, raw)
}

// mustMarshalSettings serializes cfg for a new file's settings section.
func mustMarshalSettings(cfg config.Config) []byte {
	raw, err := config.Marshal(cfg)
	if err != nil {
		fatal(i18n.T("cli.err_write_config", err))
	}
	return raw
}

// openSettingsSession unlocks the keystore for a CLI command that reads
// or changes an encrypted setting, and returns the session together
// with its settings.
func openSettingsSession() (session *keystore.UnlockedSlot, cfg config.Config, ksPath string) {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_keystore_path", err))
	}
	cfgPath := configPath(ksPath)
	i18n.SetActive(i18n.ParseLang(config.LoadLang(cfgPath)))
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found_run_first"))
	}
	session = unlockKeystoreSession(ksPath)
	return session, sessionSettings(session, cfgPath), ksPath
}

// runLang shows or sets the language saved in config. Run from the shell,
// before or after using neutrino, it's not a TUI command: the language
// never changes live in an already-running session.
func runLang(args []string) {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_keystore_path", err))
	}
	cfgPath := configPath(ksPath)
	lang := config.LoadLang(cfgPath)
	i18n.SetActive(i18n.ParseLang(lang))

	if len(args) == 0 {
		fmt.Print(i18n.T("cli.lang_current", lang))
		return
	}

	arg := strings.ToLower(strings.TrimSpace(args[0]))
	switch i18n.Lang(arg) {
	case i18n.LangIT, i18n.LangEN, i18n.LangFR, i18n.LangDE, i18n.LangES, i18n.LangRO, i18n.LangRU:
	default:
		fatal(i18n.T("cli.lang_invalid", args[0]))
	}

	if err := config.SaveClear(cfgPath, arg); err != nil {
		fatal(i18n.T("cli.err_write_config", err))
	}
	i18n.SetActive(i18n.Lang(arg))
	fmt.Print(i18n.T("cli.lang_set", arg))
}

// runDebug starts Neutrino normally (the same path as `neutrino` with no
// arguments: wizard on first run, TUI otherwise) with internal debug
// (dbg(), see internal/client/debug.go) active from the very first
// instant and written directly to a file, not to the Console tab, which
// lives only in RAM and disappears if the process dies in a crash.
// Intended to capture what happens right before a crash that would
// otherwise leave no other output, without having to manually open
// /pgm-debug on at every startup.
func runDebug(filename string) {
	stop, err := client.SetDebugFile(filename)
	if err != nil {
		fatal(i18n.T("cli.err_debug_file", filename, err))
	}
	defer stop()
	runMain("")
}

func bridgesPath(ksPath string) string {
	return filepath.Join(filepath.Dir(ksPath), "tor_bridges")
}

// convertContacts converts a list of keystore.Contact into internal/client's
// mirror type (tui.ContactInfo), recomputing NetAddr from addressFromPub
// (never persisted on Contact).
func convertContacts(contacts []keystore.Contact, addressFromPub func(ed25519.PublicKey) string) []tui.ContactInfo {
	out := make([]tui.ContactInfo, 0, len(contacts))
	for _, c := range contacts {
		if len(c.IdentityPub) != 32 {
			continue
		}
		out = append(out, tui.ContactInfo{
			Username:        c.Username,
			LocalName:       c.LocalName,
			NetAddr:         addressFromPub(c.IdentityPub),
			IdentityPub:     c.IdentityPub,
			LastAckAt:       c.LastAckAt,
			LastSeenAt:      c.LastSeenAt,
			Verified:        c.Verified,
			IntroducedBy:    c.IntroducedBy,
			IntroducedByPub: c.IntroducedByPub,
			MLKEMPub:        c.MLKEMPub,
			MLDSAPub:        c.MLDSAPub,
			KnownDevicePub:  c.KnownDevicePub,
			// CloneDevices: tui.ContactInfo is an independent mirror of the
			// keystore, Devices is a map, copying the Contact struct
			// doesn't isolate it (see keystore.Contact.CloneDevices).
			// Without this, any mutation of a *DeviceRelation inside
			// tui.go (applyRelInit and similar, which assume a mirror
			// safely mutable outside ks.mu) would silently write into the
			// live keystore too.
			Devices:            c.CloneDevices(),
			SiblingRevocations: c.CloneSiblingRevocations(),
		})
	}
	return out
}

// convertDeviceRecords converts a list of keystore.DeviceRecord into
// internal/client's mirror type (tui.DeviceRecordInfo), for KnownDevices.
func convertDeviceRecords(recs []keystore.DeviceRecord) []tui.DeviceRecordInfo {
	out := make([]tui.DeviceRecordInfo, 0, len(recs))
	for _, rec := range recs {
		out = append(out, tui.DeviceRecordInfo{
			DeviceID:  rec.DeviceID,
			DevicePub: rec.DevicePub,
			Label:     rec.Label,
			AddedAt:   rec.AddedAt,
		})
	}
	return out
}

const bridgesBaseURL = "https://bridges.torproject.org/bridges/en?transport="

var reHTMLTag = regexp.MustCompile(`<[^>]+>`)

func fetchBridges(transport string) ([]string, error) {
	url := bridgesBaseURL + transport
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(i18n.T("cli.err_unexpected_response", resp.Status))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	text := reHTMLTag.ReplaceAllString(string(body), " ")
	text = strings.ReplaceAll(text, "&#10;", "\n")
	text = strings.ReplaceAll(text, "&amp;", "&")

	prefix := transport + " "
	var bridges []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if strings.HasPrefix(line, prefix) {
			bridges = append(bridges, line)
		}
	}
	return bridges, nil
}

// ── animated QR optical transfer (fountain coding) ──────────────────────────
//
// Out-of-band file exchange, with no network at all (neither Tor/I2P nor
// BLE), the only requirement is that sender and receiver can see each
// other (the sender's screen, the receiver's camera). Encrypted with a
// password (Argon2id, same parameters as the keystore, see
// internal/keystore.deriveKey) because the channel is by definition
// visible to anyone watching the screen during transmission, not just
// the intended recipient.

// qrOpticalArgonTime/Memory/Threads/KeyLen, same values as
// internal/keystore (not exported from that package, duplicated here:
// they're Argon2id constants, not shared state, no risk of silent
// divergence).
const (
	qrOpticalArgonTime    = 3
	qrOpticalArgonMemory  = 64 * 1024
	qrOpticalArgonThreads = 4
	qrOpticalKeyLen       = 32
	qrOpticalSaltLen      = 16
)

func qrOpticalDeriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, qrOpticalArgonTime, qrOpticalArgonMemory, qrOpticalArgonThreads, qrOpticalKeyLen)
}

// runQRSend reads a file and displays it as an endless sequence of
// animated QR codes (fountain coding, internal/qroptical), keeps running
// until the user interrupts with Ctrl-C: the sender has no way of knowing
// when the receiver has finished (no return channel), it must wait for
// their confirmation out of band (by voice, or in any case not on this
// same channel).
func runQRSend(args []string) {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, i18n.T("cli.qr_send_usage"))
		os.Exit(1)
	}
	path := pickQRSendFile()
	if path == "" {
		fmt.Println(i18n.T("common.cancelled"))
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fatal(i18n.T("cli.err_qr_read_file", err))
	}
	data = packQRPayload(filepath.Base(path), data)

	// "qr send" never logs in, so it cannot read the encrypted settings:
	// the compression question starts from the built-in default of
	// strong_compression_enabled.
	cfg := config.Default()
	promptKey := "cli.qr_send_compress_prompt_default_off"
	if cfg.StrongCompressionEnabled {
		promptKey = "cli.qr_send_compress_prompt_default_on"
	}
	compressAns := strings.ToLower(prompt(i18n.T(promptKey)))
	strongCompression := cfg.StrongCompressionEnabled
	if cfg.StrongCompressionEnabled && compressAns == i18n.T("common.no") {
		strongCompression = false
	}
	if !cfg.StrongCompressionEnabled && compressAns == i18n.T("common.yes") {
		strongCompression = true
	}
	data, err = shared.PackData(data, strongCompression)
	if err != nil {
		fatal(i18n.T("cli.err_qr_encrypt", err))
	}

	fmt.Print(i18n.T("cli.qr_transfer_password_prompt"))
	pwd1, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	fmt.Print(i18n.T("common.password_confirm_prompt"))
	pwd2, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	mismatch := string(pwd1) != string(pwd2)
	zeroBytes(pwd2)
	if mismatch {
		zeroBytes(pwd1)
		fatal(i18n.T("common.err_passwords_mismatch"))
	}
	password := string(pwd1)
	zeroBytes(pwd1)

	salt := make([]byte, qrOpticalSaltLen)
	if _, err := rand.Read(salt); err != nil {
		fatal(i18n.T("cli.err_qr_encrypt", err))
	}
	key := qrOpticalDeriveKey(password, salt)
	encoded, err := shared.Encrypt(key, data, nil)
	if err != nil {
		fatal(i18n.T("cli.err_qr_encrypt", err))
	}
	cipherRaw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		fatal(i18n.T("cli.err_qr_encrypt", err))
	}
	payload := append(append([]byte(nil), salt...), cipherRaw...)

	sendAnimatedQRLoop(payload, "cli.qr_send_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration())
}

// sendAnimatedQRLoop displays a continuous stream of animated QR codes
// (fountain code, internal/qroptical) for payload, already prepared
// (already encrypted by the caller), core shared by runQRSend (which
// encrypts with the user's password before calling it) and the animated
// backup/sync variants (already encrypted by the keystore/mnemonic, no
// additional password). The protocol doesn't know when the receiver has
// finished: the stream runs until the user presses Enter, after an
// out-of-band confirmation, or until timeout expires, so it never stays
// on screen unattended. introMsgKey receives sender.K() as its only
// argument.
func sendAnimatedQRLoop(payload []byte, introMsgKey string, frameDelay, timeout time.Duration) {
	sender, err := qroptical.NewSender(payload, 0)
	if err != nil {
		fatal(i18n.T("cli.err_qr_encrypt", err))
	}

	fmt.Print(i18n.T(introMsgKey, sender.K()))
	closed := make(chan struct{})
	go func() {
		readLine()
		close(closed)
	}()
	deadline := time.Now().Add(timeout)
	frames := 0
	for time.Now().Before(deadline) {
		text := sender.NextFrame()
		q, err := qrcode.New(text, qrcode.Medium)
		if err != nil {
			fatal(i18n.T("cli.err_qr_optical_gen", err))
		}
		frames++
		fmt.Print("\033[H\033[2J")
		fmt.Println(q.ToSmallString(false))
		fmt.Print(i18n.T("cli.qr_send_status", frames, sender.K(), time.Until(deadline).Round(time.Second)))
		select {
		case <-closed:
			fmt.Println()
			return
		case <-time.After(frameDelay):
		}
	}
	fmt.Println()
}

// receiveAnimatedQR reads a stream of animated QR codes (fountain code,
// internal/qroptical) from the webcam until it reconstructs the whole
// payload or the timeout expires, core shared by runQRReceive (which
// then decrypts the payload with the user's password) and the animated
// restore/sync-import variants (which instead decrypt with the 24-word
// mnemonic, no additional password).
func receiveAnimatedQR(timeout time.Duration) ([]byte, error) {
	fmt.Print(i18n.T("cli.qr_receive_wait"))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	recv := qroptical.NewReceiver()
	lastPrinted := -1
	scanErr := qrscan.ScanCameraContinuous(ctx, nil, func(text string) bool {
		recv.AddFrameText(text)
		known, total := recv.Progress()
		if total > 0 && known != lastPrinted {
			lastPrinted = known
			fmt.Print(i18n.T("cli.qr_receive_progress", known, total))
		}
		return recv.Done()
	})
	if scanErr != nil && !recv.Done() {
		return nil, errors.New(i18n.T("cli.err_qr_camera_scan", scanErr))
	}
	if !recv.Done() {
		return nil, errors.New(i18n.T("cli.err_qr_incomplete"))
	}
	return recv.Bytes(), nil
}

// runQRReceive reads a transfer started with "qr send" from the webcam,
// until it has reconstructed it whole or qrOpticalScanTimeout expires.
func runQRReceive(args []string) {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, i18n.T("cli.qr_receive_usage"))
		os.Exit(1)
	}

	fmt.Print(i18n.T("cli.qr_transfer_password_prompt"))
	pwd, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	password := string(pwd)
	zeroBytes(pwd)

	payload, err := receiveAnimatedQR(config.Default().QRScanTimeoutDuration())
	if err != nil {
		fatal(err.Error())
	}
	if len(payload) < qrOpticalSaltLen {
		fatal(i18n.T("cli.err_qr_decrypt", errors.New("payload too short")))
	}
	salt, cipherRaw := payload[:qrOpticalSaltLen], payload[qrOpticalSaltLen:]
	key := qrOpticalDeriveKey(password, salt)
	plain, err := shared.Decrypt(key, base64.StdEncoding.EncodeToString(cipherRaw), nil)
	if err != nil {
		fatal(i18n.T("cli.err_qr_decrypt", err))
	}
	// The one-byte marker written by shared.PackData makes the pack
	// self-describing: correct regardless of how the sender set
	// compression, no prior coordination needed.
	plain, err = shared.UnpackData(plain)
	if err != nil {
		fatal(i18n.T("cli.err_qr_decrypt", err))
	}
	name, plain, err := unpackQRPayload(plain)
	if err != nil {
		fatal(i18n.T("cli.err_qr_decrypt", err))
	}
	loc, ok, err := tui.PickSaveLocation(i18n.T("cli.qr_receive_save_title"), name, "")
	if err != nil {
		fatal(i18n.T("cli.err_qr_write_file", err))
	}
	if !ok {
		fmt.Println(i18n.T("common.cancelled"))
		return
	}
	outPath := tui.UniqueDestPath(loc.Dir, loc.Name)
	if err := os.WriteFile(outPath, plain, 0600); err != nil {
		fatal(i18n.T("cli.err_qr_write_file", err))
	}
	fmt.Print(i18n.T("cli.qr_receive_done", outPath, len(plain)))
}

// pickQRSendFile asks for the file to send with the filesystem browser,
// starting at the home directory, until a single file is chosen; "" when
// the user cancels.
func pickQRSendFile() string {
	for {
		files, err := tui.PickFiles("")
		if err != nil {
			fatal(i18n.T("cli.err_qr_read_file", err))
		}
		switch len(files) {
		case 0:
			return ""
		case 1:
			return files[0]
		}
		fmt.Fprintln(os.Stderr, i18n.T("cli.qr_send_pick_one"))
	}
}

// packQRPayload prefixes data with the file's name, carried inside the
// encrypted payload of "qr send": a 2-byte big-endian length, then the
// name.
func packQRPayload(name string, data []byte) []byte {
	if len(name) > 0xFFFF {
		name = name[:0xFFFF]
	}
	out := make([]byte, 2, 2+len(name)+len(data))
	binary.BigEndian.PutUint16(out, uint16(len(name)))
	out = append(out, name...)
	return append(out, data...)
}

// unpackQRPayload splits what packQRPayload joined. The name is reduced
// to its last path element, so a crafted payload can never point outside
// the folder the user picks.
func unpackQRPayload(payload []byte) (name string, data []byte, err error) {
	if len(payload) < 2 {
		return "", nil, errors.New(i18n.T("cli.err_qr_payload"))
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	if len(payload) < 2+n {
		return "", nil, errors.New(i18n.T("cli.err_qr_payload"))
	}
	name = filepath.Base(filepath.Clean("/" + string(payload[2:2+n])))
	if name == "/" || name == "." {
		name = "received"
	}
	return name, payload[2+n:], nil
}

var stdinReader = bufio.NewReader(os.Stdin)

func readLine() string {
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func prompt(label string) string {
	fmt.Print(label)
	return strings.TrimSpace(readLine())
}

// printRetryError prints a wizard validation error without exiting,
// unlike fatal, the caller loops back and asks again instead of losing
// everything already entered earlier in the same wizard run.
func printRetryError(msg string) {
	fmt.Fprintln(os.Stderr, i18n.T("common.error_prefix")+msg)
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, i18n.T("common.error_prefix")+msg)
	os.Exit(1)
}

// ── identity QR ──────────────────────────────────────────────────────────────

// identityQRContent returns the QR's content:
//
//	nu://username/base64pubkey                                    (Ed25519 only)
//	nu://username/base64pubkey/base64mlkempub                     (+ ML-KEM)
//	nu://username/base64pubkey/base64mlkempub/base64mldsapub      (+ ML-DSA)
//
// mlkemPub (1184 bytes, ks.MLKEMPubBytes()) is the identity's durable
// ML-KEM-768 encapsulation key, a fixed-length segment (1580 base64
// characters, see internal/client/tui: nuURIMLKEMB64Len). mldsaPub
// (1952 bytes, ks.MLDSAPubBytes()) is the network identity's durable
// ML-DSA-65 signing key, a fixed-length segment (2604 base64 characters,
// see nuURIMLDSAB64Len). With all three segments the content exceeds a
// single QR frame's capacity (~1700 characters with ML-KEM only, +2604
// with ML-DSA), printAndSaveQR below falls back to multi-QR when
// needed, reusing the same chunking already used in production for
// backup/sync (keystore.ChunkBlob/AssembleQRMulti).
func identityQRContent(username string, pub ed25519.PublicKey, mlkemPub, mldsaPub []byte) string {
	s := "nu://" + username + "/" + base64.StdEncoding.EncodeToString(pub)
	if len(mlkemPub) > 0 {
		s += "/" + base64.StdEncoding.EncodeToString(mlkemPub)
	}
	if len(mldsaPub) > 0 {
		s += "/" + base64.StdEncoding.EncodeToString(mldsaPub)
	}
	return s
}

// ── backup / restore ─────────────────────────────────────────────────────────

func runBackup() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found_run_first"))
	}
	session := unlockKeystoreSession(ksPath)
	ks := session.Identity

	words, err := ks.Mnemonic()
	if err != nil {
		fatal(i18n.T("backup.err_backup", err))
	}

	fmt.Println()
	fmt.Println("════════════════════════════════════════════════════════")
	fmt.Println(i18n.T("backup.title"))
	fmt.Println("════════════════════════════════════════════════════════")
	fmt.Println()
	fmt.Println(i18n.T("backup.write_down_hint"))
	fmt.Println(i18n.T("backup.recover_hint"))
	fmt.Println()
	for i, w := range words {
		fmt.Printf("  %2d. %-12s", i+1, w)
		if (i+1)%4 == 0 {
			fmt.Println()
		}
	}
	fmt.Println()
	fmt.Println("════════════════════════════════════════════════════════")
	fmt.Println()

	// Full backup, asks for the format
	fmt.Println(i18n.T("backup.full_backup_prompt"))
	fmt.Println(i18n.T("backup.option_bin"))
	fmt.Println(i18n.T("backup.option_qr_animated"))
	fmt.Print(i18n.T("backup.choice_prompt_skip"))
	choice := strings.TrimSpace(readLine())
	if choice != "1" && choice != "2" {
		fmt.Println()
		return
	}

	invite := promptBackupInvite(session, ksPath)
	if choice == "1" {
		backupSaveBin(session, invite, time.Now().Format("20060102"))
	} else {
		backupSaveQRAnimated(session, invite, sessionSettings(session, configPath(ksPath)))
	}
	fmt.Println()
}

// promptBackupInvite asks how many devices may be born from the backup
// and this device's network password, and returns the invitation the
// backup carries. A duress session asks the same and returns none.
func promptBackupInvite(session *keystore.UnlockedSlot, ksPath string) *keystore.Invite {
	count := 1
	for {
		fmt.Print(i18n.T("backup.devices_prompt"))
		in := strings.TrimSpace(readLine())
		if in == "" {
			break
		}
		n, err := strconv.Atoi(in)
		if err == nil && n >= 1 && n <= 99 {
			count = n
			break
		}
		printRetryError(i18n.T("backup.err_devices_count"))
	}
	for {
		fmt.Print(i18n.T("backup.net_password_prompt"))
		pwd, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		if session.Identity.IsDuress {
			zeroBytes(pwd)
			return nil
		}
		invite, err := session.NewInvite(string(pwd), count)
		if errors.Is(err, keystore.ErrNetPassword) {
			zeroBytes(pwd)
			printRetryError(i18n.T("tui.err_net_password_wrong"))
			continue
		}
		if err != nil {
			zeroBytes(pwd)
			fatal(i18n.T("backup.err_backup", err))
		}
		labels := devicenet.SignSiblings(session, ksPath, string(pwd))
		zeroBytes(pwd)
		if len(labels) > 0 {
			fmt.Println(devicenet.SiblingsSignedLine(labels))
		}
		return &invite
	}
}

// backupSaveQRAnimated shows the full backup as a stream of animated QR
// codes (fountain code), the same encrypted payload as the .bin file;
// the receiver scans it with "neutrino restore" (animated QR option).
func backupSaveQRAnimated(session *keystore.UnlockedSlot, invite *keystore.Invite, cfg config.Config) {
	data, err := session.ExportQRAnimated(invite)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_qr", err))
		return
	}
	sendAnimatedQRLoop(data, "cli.qr_animated_backup_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration())
}

func backupSaveBin(session *keystore.UnlockedSlot, invite *keystore.Invite, now string) {
	data, err := session.ExportBackupFile(invite)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_export", err))
		return
	}
	outPath := "neutrino-backup-" + now + ".bin"
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_write_file", err))
		return
	}
	fmt.Print(i18n.T("backup.file_saved", outPath))
	fmt.Println(i18n.T("backup.keep_safe_hint"))
	fmt.Println(i18n.T("backup.restore_needs_both_hint"))
}

func runSyncExport() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found"))
	}
	session := unlockKeystoreSession(ksPath)
	ks := session.Identity

	if len(ks.Contacts) == 0 {
		fmt.Println(i18n.T("sync.empty_contacts"))
		return
	}

	fmt.Print(i18n.T("sync.contacts_count", len(ks.Contacts)))
	fmt.Println(i18n.T("sync.export_format_title"))
	fmt.Println(i18n.T("sync.option_bin"))
	fmt.Println(i18n.T("sync.option_qr"))
	fmt.Println(i18n.T("sync.option_both"))
	fmt.Println(i18n.T("sync.option_qr_animated"))
	fmt.Print(i18n.T("sync.choice_prompt_default1"))
	choice := strings.TrimSpace(readLine())
	if choice == "" {
		choice = "1"
	}

	now := time.Now().Format("20060102-150405")
	if choice == "1" || choice == "3" {
		syncSaveBin(ks, now)
	}
	if choice == "2" || choice == "3" {
		syncSaveQR(ks, now)
	}
	if choice == "4" {
		syncSaveQRAnimated(ks, sessionSettings(session, configPath(ksPath)))
	}
}

// syncSaveQRAnimated shows the encrypted contact list as a stream of
// animated QR codes (fountain code), an additional mode alongside
// syncSaveQR (static QR), not a replacement for it: same payload as
// ExportSync (already without size limits), no additional password.
func syncSaveQRAnimated(ks *keystore.Keystore, cfg config.Config) {
	data, err := ks.ExportSync()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_export", err))
		return
	}
	sendAnimatedQRLoop(data, "cli.qr_animated_sync_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration())
}

func syncSaveBin(ks *keystore.Keystore, now string) {
	data, err := ks.ExportSync()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_export", err))
		return
	}
	outPath := "neutrino-sync-" + now + ".bin"
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_write_file", err))
		return
	}
	fmt.Print(i18n.T("sync.file_saved", outPath, len(ks.Contacts)))
	fmt.Println(i18n.T("sync.transfer_hint", outPath))
}

func syncSaveQR(ks *keystore.Keystore, now string) {
	data, err := ks.ExportSyncQR()
	if err != nil && !errors.Is(err, keystore.ErrSyncQRTooLarge) {
		fmt.Fprintln(os.Stderr, i18n.T("sync.err_qr", err))
		return
	}

	if errors.Is(err, keystore.ErrSyncQRTooLarge) {
		// Contact list too large for a single QR, multi-QR
		chunks, err := ks.ExportSyncQRMulti()
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("sync.err_multi_qr", err))
			return
		}
		fmt.Print(i18n.T("sync.large_contacts", len(chunks)))
		for i, chunk := range chunks {
			fmt.Printf("[Enter for QR %d/%d]", i+1, len(chunks))
			readLine()
			q, err := qrscan.EncodeVerified(string(chunk), qrcode.Medium)
			if err != nil {
				fmt.Fprintln(os.Stderr, i18n.T("cli.err_qr_gen_n", i+1, err))
				continue
			}
			fmt.Print(i18n.T("cli.qr_n_of_total", i+1, len(chunks)))
			fmt.Println(q.ToSmallString(false))
			base := fmt.Sprintf("neutrino-sync-%s-part%d", now, i+1)
			if err := q.WriteFile(qrscan.PixelsPerModule, base+".png"); err == nil {
				fmt.Printf("  PNG: %s.png\n", base)
			}
			if err := os.WriteFile(base+".chunk", chunk, 0600); err == nil {
				fmt.Printf("  Chunk: %s.chunk\n", base)
			}
		}
		fmt.Print(i18n.T("sync.import_on_pc_hint", now))
		return
	}

	// Single QR
	q, err := qrscan.EncodeVerified(string(data), qrcode.Medium)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_qr_gen", err))
		return
	}
	fmt.Print(i18n.T("sync.contacts_header", len(ks.Contacts)))
	fmt.Println(q.ToSmallString(false))
	outPng := "neutrino-sync-" + now + ".png"
	outBin := "neutrino-sync-" + now + ".bin"
	if err := q.WriteFile(qrscan.PixelsPerModule, outPng); err == nil {
		fmt.Printf("PNG: %s\n", outPng)
	}
	if err := os.WriteFile(outBin, data, 0600); err == nil {
		fmt.Print(i18n.T("sync.bin_saved_pc_hint", outBin))
	}
}

func runSyncImport(files []string) {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found"))
	}
	session := unlockKeystoreSession(ksPath)

	// Reads and assembles file(s) (a single .bin, or several .chunk)
	var data []byte
	if len(files) == 1 {
		data, err = os.ReadFile(files[0])
		if err != nil {
			fatal(i18n.T("sync.err_read_file", err))
		}
		// If the file is an NTR3 chunk, assemble it as a sequence of one
		if len(data) >= 4 && string(data[:4]) == "NTR3" {
			assembled, aErr := keystore.AssembleQRMulti([][]byte{data})
			if aErr != nil {
				fatal(i18n.T("cli.err_chunk_assembly", aErr))
			}
			data = assembled
		}
	} else {
		chunks := make([][]byte, 0, len(files))
		for _, f := range files {
			b, rErr := os.ReadFile(f)
			if rErr != nil {
				fatal(i18n.T("cli.err_read_chunk", f, rErr))
			}
			chunks = append(chunks, b)
		}
		data, err = keystore.AssembleQRMulti(chunks)
		if err != nil {
			fatal(i18n.T("cli.err_chunk_assembly", err))
		}
	}

	finishSyncImport(session, sessionSettings(session, configPath(ksPath)), ksPath, data)
}

// runSyncImportQR imports the contact list by reading a stream of
// animated QR codes (fountain code) from the webcam instead of from a
// file, an additional mode alongside runSyncImport (file/.chunk), not a
// replacement for it.
func runSyncImportQR() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found"))
	}
	session := unlockKeystoreSession(ksPath)

	data, err := receiveAnimatedQR(sessionSettings(session, configPath(ksPath)).QRScanTimeoutDuration())
	if err != nil {
		fatal(err.Error())
	}

	finishSyncImport(session, sessionSettings(session, configPath(ksPath)), ksPath, data)
}

// finishSyncImport asks for the 24-word mnemonic, decrypts data (already
// reassembled, regardless of source: file/.chunk or animated QR) and
// merges the resulting contacts into the keystore, core shared by
// runSyncImport and runSyncImportQR.
func finishSyncImport(session *keystore.UnlockedSlot, cfg config.Config, ksPath string, data []byte) {
	fmt.Println(i18n.T("sync.enter_mnemonic"))
	fmt.Print("> ")
	line := readLine()
	words := strings.Fields(line)
	if len(words) != 24 {
		fatal(i18n.T("common.err_need_24_words", len(words)))
	}

	incoming, err := keystore.ImportSync(words, data)
	if err != nil {
		fatal(i18n.T("sync.err_import", err))
	}

	// nil: the manual file/QR sync format (NTRINO03) carries no source
	// device identifier, no sibling revocation is attributed through
	// this path.
	var added, updated int
	if session.Identity.IsDuress {
		added, updated, _, err = session.AddPlainContacts(incoming, nil)
	} else {
		var duressIdx int
		var duressKi, duressPlain []byte
		added, updated, _, duressIdx, duressKi, duressPlain, err = session.AddMirroredContacts(incoming, nil, func(existingFirstNames map[string]bool) keystore.Contact {
			return buildFakeContact(cfg, existingFirstNames)
		})
		if err == nil && added > 0 {
			err = session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
		}
	}
	if err != nil {
		fatal(i18n.T("cli.err_save_keystore", err))
	}
	if added == 0 && updated == 0 {
		fmt.Println(i18n.T("sync.already_synced"))
		return
	}

	if session.Identity.IsDuress || added == 0 {
		err = session.SaveSlot(ksPath)
	}
	if err != nil {
		fatal(i18n.T("cli.err_save_keystore", err))
	}
	fmt.Print(i18n.T("sync.done", added, updated))
}

// ── nuke ─────────────────────────────────────────────────────────────────────

// secureWipeDirFiles lists every regular file present directly in dir
// (non-recursive, Neutrino never creates subdirectories inside the
// config dir). Used by wipeConfigDir so it doesn't limit itself to
// keystore+config.json by name: the same directory can also hold
// tor_bridges, identity-qr-*.png (one per identity in the keystore), and
// any keystore backups the user saved there
// (neutrino-backup-*.bin/.png/.chunk, neutrino-sync-*.bin/.png/.chunk),
// all of them must be overwritten like the keystore itself, never left
// on disk in the clear.
func secureWipeDirFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		paths = append(paths, filepath.Join(dir, entry.Name()))
	}
	return paths, nil
}

// secureDelete overwrites the file with random data for passes rounds,
// then deletes it. Uses a 64 KB buffer to avoid allocating the whole
// file in RAM.
func secureDelete(path string, passes int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	size := info.Size()

	if size > 0 {
		const chunk = 64 * 1024
		buf := make([]byte, chunk)
		for pass := range passes {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return errors.New(i18n.T("nuke.err_seek_pass", pass+1, err))
			}
			remaining := size
			for remaining > 0 {
				n := int64(len(buf))
				if n > remaining {
					n = remaining
				}
				if _, err := rand.Read(buf[:n]); err != nil {
					f.Close()
					return errors.New(i18n.T("nuke.err_rand", err))
				}
				if _, err := f.Write(buf[:n]); err != nil {
					f.Close()
					return errors.New(i18n.T("nuke.err_write", err))
				}
				remaining -= n
			}
			if err := f.Sync(); err != nil {
				f.Close()
				return errors.New(i18n.T("nuke.err_sync_pass", pass+1, err))
			}
		}
	}

	f.Close()
	return os.Remove(path)
}

// runNukeOverwriteInPlace is the nuke mechanism for nukeOnExit (`/sec-nukex`,
// the timed nuke, and remote_nuke on the TARGET side, all three set the
// same flag via cmdNukeX in internal/client/tui/tui.go): overwrites EVERY contact of session's
// identity, in place (OverwriteAllContacts, same treatment as a normal
// contact-deletion, applied to all of them at once), NEVER deletes or
// even touches the keystore file's own existence: no trigger ever
// deletes a file. Never
// prints anything: an anti-forensic wipe visible on the screen/terminal
// (or a persistent scrollback/log) would itself be evidence that it just
// happened. wipeConfigDir below is NOT part of this trigger grid, it
// backs the unrelated, explicitly confirmed /sec-clear-all, which DOES
// delete the file on purpose.
//
// Does NOT exit the process and does NOT promote duress itself, purely
// the data mutation. The caller (runOnce's own loop, see nukeRequested)
// calls session.PromoteDuress() right after and loops, keeping Tor/I2P
// and the process alive, see that loop's own doc comment.
//
// After the contact overwrite is committed, every slot but the
// fittizio's (every real identity, the triggering one included, and
// every noise slot) is overwritten with fresh random bytes of the same
// size and the container written back to disk
// (ObliterateAllButDuressAndWrite, which also refuses every later save
// through this session), unconditionally, regardless of whether any
// contact existed to overwrite: no real password opens anything after
// a trigger, same as duress typed at login (unlockKeystoreSession
// above). The revocations of the destroyed identities' contacts are
// left to the sibling devices.
func runNukeOverwriteInPlace(session *keystore.UnlockedSlot, ksPath string) {
	duressIdx, duressKi, duressPlain, emptied, err := session.OverwriteAllContacts()
	if err == nil && emptied > 0 {
		_ = session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
	}
	_ = session.ObliterateAllButDuressAndWrite(ksPath)
}

// wipeConfigDir overwrites and deletes every file in ksPath's directory
// keystore, config.json, tor_bridges, any backup/QR file saved there,
// and any future file with the same need, then removes the now-empty
// directory itself. Falls back to just the keystore and its config file
// if enumerating the directory fails. Called only after an
// explicit, confirmed action (/sec-clear-all), never by a nuke trigger,
// which must never delete the file (see runNukeOverwriteInPlace above).
func wipeConfigDir(ksPath string) {
	configDir := filepath.Dir(ksPath)

	paths, err := secureWipeDirFiles(configDir)
	if err != nil {
		paths = []string{ksPath, configPath(ksPath)}
	}
	for _, path := range paths {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		_ = secureDelete(path, 10)
	}

	os.Remove(configDir)
}

func runRestore() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); err == nil {
		fmt.Print(i18n.T("restore.overwrite_prompt"))
		if r := strings.ToLower(strings.TrimSpace(readLine())); r != i18n.T("common.yes") {
			fmt.Println(i18n.T("common.cancelled"))
			return
		}
	}

	fmt.Println()
	fmt.Println(i18n.T("restore.enter_mnemonic"))
	fmt.Print("> ")
	line := readLine()
	words := strings.Fields(line)
	if len(words) == 0 {
		// one-word-per-line mode
		for i := range 24 {
			fmt.Print(i18n.T("restore.word_prompt", i+1))
			w := strings.TrimSpace(readLine())
			if w == "" {
				fatal(i18n.T("restore.err_interrupted"))
			}
			words = append(words, w)
		}
	}
	if len(words) != 24 {
		fatal(i18n.T("common.err_need_24_words", len(words)))
	}

	// Backup source
	fmt.Println(i18n.T("restore.source_title"))
	fmt.Println(i18n.T("restore.option_bin"))
	fmt.Println(i18n.T("restore.option_qr_animated"))
	fmt.Print(i18n.T("restore.choice_prompt_identity_only"))
	srcChoice := strings.TrimSpace(readLine())

	var ks *keystore.Keystore
	switch srcChoice {
	case "1":
		fmt.Print(i18n.T("restore.bin_path_prompt"))
		backupPath := strings.TrimSpace(readLine())
		if backupPath == "" {
			fatal(i18n.T("common.err_path_required"))
		}
		data, err := os.ReadFile(backupPath)
		if err != nil {
			fatal(i18n.T("common.err_read_file", err))
		}
		ks, err = keystore.ImportFromBackupFile(words, data)
		if err != nil {
			fatal(i18n.T("restore.err_from_file", err))
		}
		fmt.Print(i18n.T("restore.full_restore_done", len(ks.Contacts)))

	case "2":
		payload, err := receiveAnimatedQR(config.Default().QRScanTimeoutDuration())
		if err != nil {
			fatal(err.Error())
		}
		ks, err = keystore.ImportFromBackupFile(words, payload)
		if err != nil {
			fatal(i18n.T("restore.err_from_file", err))
		}
		fmt.Print(i18n.T("restore.full_restore_done", len(ks.Contacts)))

	default:
		username := prompt(i18n.T("common.username_prompt"))
		if username == "" {
			fatal(i18n.T("common.err_username_required"))
		}
		ks, err = keystore.ImportFromMnemonic(words, username)
		if err != nil {
			fatal(i18n.T("restore.err_from_words", err))
		}
		fmt.Println(i18n.T("restore.identity_recovered"))
	}

	// A restored file starts from the default settings: the backup never
	// carries the encrypted settings section.
	cfg := config.Default()
	netKind, err := transport.ParseKind(cfg.Net)
	if err != nil {
		netKind = transport.KindTor
	}
	addr := addressFromPubForNet(netKind, ks.IdentityPubKey())
	fmt.Print(i18n.T("restore.net_address", addr))

	fmt.Println()
	fmt.Println(i18n.T("wizard.file_password_intro"))
	pwdFile := promptNewKeystorePassword()
	fmt.Println()
	fmt.Println(i18n.T("wizard.identity_password_intro"))
	pwdIdentity := promptNewKeystorePassword()

	duressUsername, duressPasswordIdentity := promptDuressSetup(pwdIdentity)
	netPassword := promptNetPassword(pwdFile, pwdIdentity, duressPasswordIdentity)
	// keystore.New directly, not createIdentity: see runWizard's own
	// identical comment, the decoy never publishes a QR here either.
	duress, err := keystore.New(duressUsername)
	if err != nil {
		fatal(i18n.T("wizard.err_identity_key", err))
	}

	if _, err := keystore.CreateFile(ksPath, pwdFile, pwdIdentity, duressPasswordIdentity, netPassword, ks, duress, mustMarshalSettings(cfg)); err != nil {
		fatal(i18n.T("cli.err_save_keystore", err))
	}
	fmt.Print(i18n.T("restore.keystore_saved", ksPath))
}

// runShowQR logs in and displays the current identity's QR as a
// fountain-code stream (sendAnimatedQRLoop, same mechanism as "qr send"),
// until Enter or the display timeout, then exits. Nothing is written to
// disk and no network is started: saving the QR as files is /cnt-show-qr's
// job, inside Neutrino, into a folder the user picks.
func runShowQR() {
	ksPath, err := keystore.DefaultPath()
	if err != nil {
		fatal(i18n.T("cli.err_config_dir", err))
	}
	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		fatal(i18n.T("cli.err_keystore_not_found_run_first"))
	}
	session := unlockKeystoreSession(ksPath)
	ks := session.Identity
	cfg := sessionSettings(session, configPath(ksPath))

	content := identityQRContent(ks.Username, ks.IdentityPubKey(), ks.MLKEMPubBytes(), ks.MLDSAPubBytes())
	sendAnimatedQRLoop([]byte(content), "cli.qr_animated_identity_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration())
}
