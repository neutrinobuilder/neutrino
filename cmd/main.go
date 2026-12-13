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

// Package main is the neutrino desktop binary: first-run wizard, slot
// unlock, the network connection (embedded Tor/I2P, room server, device
// channel), the TUI, backup and restore, QR transfers and the rescue pod.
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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	"neutrino/internal/keymodel"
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
	s := i18n.T("cli.usage", version.Full(), cfgPath)
	if b := version.ComponentBlock(); b != "" {
		s += "\n" + b
	}
	return s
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
	// to write the RAM image (identityKey, device keys, in-transit
	// plaintext) to disk. Best-effort: a process can only ever *lower* its
	// own RLIMIT_CORE, no privilege required; ignored if unsupported.
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})

	termuxenv.FixLocalTimezone()
	i18n.SetActive(loadActiveLang())
	keystore.SecretAccess = func(secret, op string) { client.Dbg("secret opened: %s, for %s", secret, op) }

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
	case "version", "--version", "-v":
		fmt.Print(i18n.T("cli.version", version.Full()) + version.ComponentBlock())
	case "--help", "-h", "help":
		fmt.Print(usage())
	default:
		fmt.Fprint(os.Stderr, i18n.T("cli.unknown_command", remaining[0], usage()))
		os.Exit(1)
	}
}

// ── main bootstrap ─────────────────────────────────────────────────────────

// addressFromPubForNet computes the address of a service whose
// encryption key derives from its signing key pub (the devices section's
// device service), on netKind.
func addressFromPubForNet(netKind transport.Kind, pub ed25519.PublicKey) string {
	return transport.DerivedAddressOf(netKind, pub)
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
// connects before the interface opens, without the connection popup.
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

	// Version and embedded components on the raw terminal right after the
	// login, before the step before connecting: the running version is the
	// first thing visible in any log provided for diagnosis, without having
	// to ask for it separately or rely on /info. Console repeats them as its
	// first lines (bootLog below).
	fmt.Print(i18n.T("cli.version", version.Full()) + version.ComponentBlock())

	// The network is chosen and started from the interface (connection
	// popup, /net-connect), which opens right after the login: everything
	// that needs no network works before the connection. The agent
	// passes its transport and connects before the interface opens.
	var override transport.Kind
	if netOverride != "" {
		k, err := transport.ParseKind(netOverride)
		if err != nil {
			fatal(i18n.T("cli.net_invalid", netOverride))
		}
		override = k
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

	// bootLog: the first Console lines, each with what a swap to the
	// decoy identity does with it (client.ConsoleKind).
	var bootLog []client.ConsoleLine
	neutral := func(text string) client.ConsoleLine {
		return client.ConsoleLine{Text: text, Kind: client.ConsoleNeutral}
	}
	// First lines of Console: the version and the embedded components,
	// already printed on the raw terminal right after the login.
	bootLog = append(bootLog, neutral(strings.TrimSpace(i18n.T("cli.version", version.Full()))))
	for _, l := range version.ComponentLines() {
		bootLog = append(bootLog, neutral(l))
	}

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
	// below), for as long as that keeps happening. The network (nc) is
	// shared across every pass and never restarted by a swap; the
	// PREVIOUS identity's hidden service/server goroutine is never torn
	// down either: it's simply abandoned, left running with its own (by
	// then emptied) contacts, never a new observable signal like an
	// onion address suddenly going dark.
	// deviceNukeCh/remoteNukeAckCh carry the device channel's remote_nuke
	// events to the TUI: a command received by this device, a command
	// of this device acknowledged by its target.
	deviceNukeCh := make(chan struct{}, 1)
	remoteNukeAckCh := make(chan string, 8)
	// alertClosedCh carries to the TUI the name of the target of an
	// alert closed on a sibling's state.
	alertClosedCh := make(chan string, 8)
	// siblingDetachedCh carries to the TUI the line saying a device left
	// the network (devicenet.DetachedLine).
	siblingDetachedCh := make(chan string, 8)
	// confirmCodeCh carries to the TUI the confirmation codes siblings
	// ask this device to show.
	confirmCodeCh := make(chan tui.ConfirmCode, 4)
	// selfConfirmedCh tells the TUI that a sibling confirmed this device.
	selfConfirmedCh := make(chan struct{}, 1)
	confirmHintCh := make(chan string, 8)
	// siblingNoticeCh carries to the TUI Console lines about the sibling
	// network (a device that entered it, devices signed).
	siblingNoticeCh := make(chan string, 16)
	// contactRootCh carries to the TUI the substitutions of a contact's
	// root the keystore applied or keeps waiting.
	contactRootCh := make(chan keystore.ContactRootChange, 16)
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
	// rootAdoptedCh carries to the TUI a new root adopted from a
	// rotation blob of another device hosting the identity.
	rootAdoptedCh := make(chan tui.RootRotationAdopted, 4)
	// carry passes Console and network tab from one TUI to the next: a
	// restart (swap to the decoy, or a trigger with nothing left to
	// destroy) shows the interface that was running and prints nothing
	// new on the terminal, never a fresh start.
	nc := newNetConn(session, ksPath, currentCfg, srvCfg, deviceEvents{
		deviceNuke:      deviceNukeCh,
		remoteNukeAck:   remoteNukeAckCh,
		alertClosed:     alertClosedCh,
		siblingDetached: siblingDetachedCh,
		confirmCode:     confirmCodeCh,
		selfConfirmed:   selfConfirmedCh,
		confirmHint:     confirmHintCh,
		identityUpdated: identityUpdatedCh,
		rootAdopted:     rootAdoptedCh,
		alertOpened:     alertOpenedCh,
		siblingNotice:   siblingNotice,
	}, override)
	defer nc.Disconnect()
	if override != "" {
		if _, err := nc.connect(); err != nil {
			fatal(err.Error())
		}
	}
	firstRun := true
	carry := &tui.Carry{}
	for {
		ks := session.Identity
		ks.OnForwarded = func(items []keystore.Forwarded) {
			for _, f := range items {
				siblingNotice(devicenet.ForwardedLine(f))
			}
		}
		ks.OnContactToConfirm = func(name string, _ []byte) {
			siblingNotice(devicenet.ContactToConfirmLine(name))
		}
		ks.OnClockSuspect = func(minutes int64) { siblingNotice(keystore.ClockSuspectLine(minutes)) }
		ks.SetNetKind(nc.kindNow())
		restart := carry.Held()
		// A contact's root substitution applied moves the member, with
		// its backlog, to the new identity key in the rooms hosted here.
		ks.OnContactRoot = func(c keystore.ContactRootChange) {
			if r := nc.Registry(); r != nil && !c.Pending && !c.Again && len(c.OldPub) > 0 {
				r.RenameMember(c.OldPub, c.NewPub)
			}
			select {
			case contactRootCh <- c:
			default:
			}
		}

		// Contact list for /cnt-active and for matching incoming knocks
		contacts := convertContacts(ks.ContactsSnapshot(), ks.ContactAddress)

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

		// Device channel actions: only on an identity with the devices
		// section (never the decoy); while not connected they answer that
		// the network is needed, the network card is built locally.
		var remoteNukeFn func(targetID []byte, netPassword string, since time.Time) error
		var detachFn func(targetID []byte, netPassword string) error
		var alertDoneFn func(targetID []byte) (bool, error)
		var requestConfirmFn func(id []byte) error
		var confirmFn func(id []byte, netPassword, code string) error
		var networkCardFn func() (devicenet.NetworkCard, error)
		var openEntryFn func(p devicenet.IndoorPrompts, done func(string, error)) func()
		var addDeviceFn func(ctx context.Context, card devicenet.NetworkCard, password string, p devicenet.IndoorPrompts) (string, error)
		var leaveNetworkFn func(password string, done func(acked, total int)) error
		var leftCosignFn func(l keystore.LeftNetwork) devicenet.Cosign
		var pendingCosignsFn func() []devicenet.Cosign
		var requestRequesterCodeFn func(id []byte) error
		var reconfirmCosignFn func(ask keystore.ReconfirmAsk) (devicenet.Cosign, bool)
		var refusalCosignFn func(a keystore.RefusalAlert) (devicenet.Cosign, bool)
		if _, hasDevices := session.Devices(); hasDevices {
			push := func() { nc.PushGraphNews(ks) }
			leaveNetworkFn = func(password string, done func(acked, total int)) error {
				if d := nc.Device(); d != nil {
					return d.Leave(password, done)
				}
				return errNoDevice()
			}
			leftCosignFn = func(l keystore.LeftNetwork) devicenet.Cosign {
				if d := nc.Device(); d != nil {
					return d.LeftCosign(l)
				}
				return devicenet.Cosign{}
			}
			networkCardFn = func() (devicenet.NetworkCard, error) {
				if d := nc.Device(); d != nil {
					return d.NetworkCard()
				}
				e, err := session.NetworkCardEntry()
				if err != nil {
					return devicenet.NetworkCard{}, err
				}
				return devicenet.NetworkCard{Entry: e, Address: addressFromPubForNet(nc.kindNow(), ed25519.PublicKey(e.Device.Sign.Ed))}, nil
			}
			openEntryFn = func(p devicenet.IndoorPrompts, done func(string, error)) func() {
				if d := nc.Device(); d != nil {
					return d.OpenEntry(p, done)
				}
				done("", errNoDevice())
				return func() {}
			}
			addDeviceFn = func(ctx context.Context, card devicenet.NetworkCard, password string, p devicenet.IndoorPrompts) (string, error) {
				if d := nc.Device(); d != nil {
					return d.AddDevice(ctx, card, password, p)
				}
				return "", errNoDevice()
			}
			remoteNukeFn = func(targetID []byte, netPassword string, since time.Time) error {
				if d := nc.Device(); d != nil {
					return d.IssueRemoteNuke(targetID, netPassword, since)
				}
				return errNoDevice()
			}
			detachFn = func(targetID []byte, netPassword string) error {
				if d := nc.Device(); d != nil {
					return d.DetachSibling(targetID, netPassword)
				}
				return errNoDevice()
			}
			alertDoneFn = func(targetID []byte) (bool, error) {
				if d := nc.Device(); d != nil {
					return d.MarkAlertDone(targetID)
				}
				return false, errNoDevice()
			}
			requestConfirmFn = func(id []byte) error {
				if d := nc.Device(); d != nil {
					return d.RequestConfirmation(ctx, id)
				}
				return errNoDevice()
			}
			confirmFn = func(id []byte, netPassword, code string) error {
				if d := nc.Device(); d != nil {
					return d.ConfirmSibling(id, netPassword, code)
				}
				return errNoDevice()
			}
			// /dev-cosign: what the other devices asked, confirmed with
			// the code shown on the device that asked.
			pendingCosignsFn = func() []devicenet.Cosign {
				if d := nc.Device(); d != nil {
					return d.PendingCosigns(push)
				}
				return nil
			}
			requestRequesterCodeFn = func(id []byte) error {
				if d := nc.Device(); d != nil {
					return d.RequestRequesterCode(ctx, id)
				}
				return errNoDevice()
			}
			refusalCosignFn = func(a keystore.RefusalAlert) (devicenet.Cosign, bool) {
				if d := nc.Device(); d != nil {
					return d.RefusalCosign(a, push)
				}
				return devicenet.Cosign{}, false
			}
			reconfirmCosignFn = func(ask keystore.ReconfirmAsk) (devicenet.Cosign, bool) {
				if d := nc.Device(); d != nil {
					return d.ReconfirmCosign(ask, push)
				}
				return devicenet.Cosign{}, false
			}
		}
		// /dev-remove: the request is saved, sent to the contacts at
		// once (or at the next connection) and, with the identity's next
		// update, to the siblings.
		requestRemovalFn := func(id keymodel.KeyID, kind keymodel.RemovalKind, since time.Time) error {
			if err := ks.RequestRemoval(id, kind, since); err != nil {
				return err
			}
			if kind == keymodel.Seized {
				for _, d := range ks.OwnDevices() {
					if d.ID == id && len(d.Sibling) > 0 {
						if err := session.MarkSeized(ksPath, d.Sibling, since); err != nil {
							return err
						}
					}
				}
			}
			if err := session.SaveSlot(ksPath); err != nil {
				return err
			}
			nc.PushGraphNews(ks)
			if d := nc.Device(); d != nil {
				d.Saved()
			}
			return nil
		}

		// Just a health check at startup (warns immediately if /sec-backup
		// won't work), the 24 words themselves aren't kept: GetBackupMnemonic
		// below recomputes them on demand, only after password verification,
		// and the TUI zeroes them as soon as the popup closes.
		if _, err := ks.Mnemonic(); err != nil {
			if !restart {
				fmt.Fprintln(os.Stderr, i18n.T("cli.warn_mnemonic_failed", err))
			}
			bootLog = append(bootLog, client.ConsoleLine{Text: strings.TrimSpace(i18n.T("cli.warn_mnemonic_failed", err))})
		}

		// Nudge for a keystore with no DeviceLabel: without a name chosen
		// by the user, /sec-remote-nuke and /dev-list would show only
		// this device's raw DeviceID, not a real blocker, but a
		// "nameless" device is hard to recognize if stolen. The wizard
		// asks for it on every new keystore (createIdentity in runWizard).
		if ks.DeviceLabel == "" {
			bootLog = append(bootLog, client.ConsoleLine{Text: strings.TrimSpace(i18n.T("cli.hint_device_label_unset"))})
		}

	runTUI:
		var nukeReason string
		var deleteIdentity bool
		nukeRequested, duressWipeRequested, clearAllRequested, err := tui.RunTUI(tui.TUIParams{
			NukeReason:             &nukeReason,
			DeleteIdentity:         &deleteIdentity,
			LocalIdentityStatus:    session.LocalIdentityStatus,
			Username:               ks.Username,
			Contacts:               contacts,
			BootLog:                bootLog,
			Carry:                  carry,
			Net:                    nc.Attached(),
			NetEvents:              nc.Events(),
			Connect:                nc.Connect,
			Disconnect:             nc.Disconnect,
			UpdateNetConfig:        updateCfg,
			BridgesPath:            bridgesPath(ksPath),
			OpenConnPopup:          firstRun && override == "",
			NetworkName:            netDisplayName(nc.kindNow()),
			SenderKeyInterval:      senderKeyInterval,
			PendingSlotLimit:       pendingSlotLimit,
			MessageRetryDelay:      messageRetryDelay,
			PendingEscalationAge:   pendingEscalationAge,
			MessageTTL:             messageTTL,
			SenderKeyMessageBudget: senderKeyMessageBudget,
			GetBackupMnemonic:      ks.Mnemonic,
			BackupExport: func(netPassword string, qr bool) ([]byte, string, error) {
				invite, signed, err := backupInvite(session, ksPath, netPassword)
				if err != nil {
					return nil, "", err
				}
				var data []byte
				if qr {
					data, err = session.ExportQRAnimated(invite)
				} else {
					data, err = session.ExportBackupFile(invite)
				}
				return data, signed, err
			},
			BackupNameDefault: func() string { return session.BackupNameDefault() },
			SaveBackupName: func(name string) error {
				return session.SaveBackupName(ksPath, name)
			},
			IdentityQRFiles: func(format string) ([]tui.SavedFile, error) {
				return identityQRFiles(ks.Username, ks.CardOf(nil), format)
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
			SelfProbeInterval:            cfg.SelfProbeIntervalDuration(),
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
			InviteQueueTimeout:           cfg.InviteQueueTimeoutDuration(),
			SysLockCh:                    sysLockCh,
			USBNukeCh:                    usbNukeCh,
			AddressFromPub:               func(pub ed25519.PublicKey) string { return ks.ContactAddress(pub) },
			MyIdentityPub:                ks.IdentityPubKey(),
			MyMLKEMPub:                   ks.MLKEMPubBytes(),
			RoomAuth:                     ks.RoomAuth,
			SealMemberDanger:             ks.SealMemberDanger,
			ForgetRoom:                   ks.ForgetRoom,
			ValidDeviceOf:                ks.ValidDeviceOf,
			ContactAddresses:             ks.ContactAddresses,
			SavedGroups:                  savedGroups,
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
			AddContact: func(username, localName string, identityPub, mlkemPub, mldsaPub []byte, introducedBy string, introducedByPub []byte, card string) error {
				decoded, err := keymodel.DecodeCard(card)
				if err != nil {
					return errors.New(i18n.T("tui.err_qr_invalid_format"))
				}
				fromCard, err := keystore.ContactFromCard(username, localName, decoded, time.Now())
				if err != nil || !bytes.Equal(fromCard.IdentityPub, identityPub) {
					return errors.New(i18n.T("tui.err_qr_invalid_format"))
				}
				real := keystore.Contact{
					Username:        username,
					LocalName:       localName,
					IdentityPub:     identityPub,
					MLKEMPub:        mlkemPub,
					MLDSAPub:        mldsaPub,
					IntroducedBy:    introducedBy,
					IntroducedByPub: introducedByPub,
					ModelRoot:       fromCard.ModelRoot,
					ModelGraph:      fromCard.ModelGraph,
				}
				// A contact added by hand lifts a previous deletion of it.
				ks.MarkManualReadd(&real)
				if ks.IsDuress {
					if _, _, _, err := session.AddPlainContacts([]keystore.Contact{real}); err != nil {
						return err
					}
					return session.SaveSlot(ksPath)
				}
				_, _, _, duressIdx, duressKi, duressPlain, err := session.AddMirroredContacts([]keystore.Contact{real}, func(existingFirstNames map[string]bool) keystore.Contact {
					return buildFakeContact(cfg, existingFirstNames)
				})
				if err != nil {
					return err
				}
				return session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
			},
			ContactDeviceCounts: ks.ContactDeviceCounts,
			UpdateContactLocalName: func(pub []byte, localName string) error {
				if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) { c.LocalName = localName }) {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
			// The TUI never holds the password: it asks the session,
			// which compares in constant time against the identity
			// password kept in the vault.
			CheckPassword: session.MatchesPasswordIdentity,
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
				if err := session.ChangePasswordIdentity(newPwd); err != nil {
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
			ClearLockSecret: func() error {
				ks.ClearLockSecret()
				return session.SaveSlot(ksPath)
			},
			HasLockSecret: ks.HasLockSecret,
			CheckLockSecret: func(candidate string) keystore.LockCheckResult {
				return ks.CheckLockSecret(candidate)
			},
			CheckDuressPassword: func(candidate string) bool {
				return session.CandidateIsDuressPassword(candidate)
			},
			InterfaceLockTimeout: currentCfg().InterfaceLockTimeoutDuration(),
			SaveInterfaceLockTimeout: func(d time.Duration) error {
				return updateCfg(func(c *config.Config) error {
					c.InterfaceLockTimeout = config.FormatDuration(d)
					return nil
				})
			},
			TimeNukeTimeout: currentCfg().TimeNukeTimeoutDuration(),
			SaveTimeNukeTimeout: func(d time.Duration) error {
				return updateCfg(func(c *config.Config) error {
					c.TimeNukeTimeout = config.FormatDuration(d)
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
			FlushContactsActivity: func(acks, seen map[shared.HexKey]time.Time) error {
				changed := ks.UpdateContactsLastAck(acks)
				changed = ks.UpdateContactsLastSeen(seen) || changed
				if !changed {
					return nil
				}
				return session.SaveSlot(ksPath)
			},
			SealKnock:    ks.SealKnockTo,
			IdentityCard: ks.CardOf,
			MyDeviceID:   ks.DeviceID,
			SiblingDevices: func() []tui.SiblingInfo {
				d, ok := session.Devices()
				if !ok {
					return nil
				}
				states := session.SiblingStates()
				confirmable := session.ConfirmableByCode()
				out := make([]tui.SiblingInfo, 0, len(d.Siblings))
				for _, s := range d.Siblings {
					out = append(out, tui.SiblingInfo{DeviceID: s.DeviceID, Label: s.Label, LastSeen: s.LastSeen,
						ToConfirm:   states[string(s.DeviceID)] == keystore.SiblingToConfirm,
						Confirmable: confirmable[string(s.DeviceID)]})
				}
				return out
			},
			RemoteNuke:          remoteNukeFn,
			CheckRemoteNuke:     func(id []byte, password string) error { return session.CheckRemoteNuke(password, id) },
			DetachSibling:       detachFn,
			DeviceNukeCh:        deviceNukeCh,
			RemoteNukeAckCh:     remoteNukeAckCh,
			OpenAlerts:          func() []tui.AlertInfo { return devicenet.OpenAlerts(session) },
			AlertDone:           alertDoneFn,
			AlertClosedCh:       alertClosedCh,
			RequestConfirmation: requestConfirmFn,
			OwnDevices:          ks.OwnDevices,
			OwnSummary:          ks.OwnSummaryNow,
			ContactInDanger:     ks.ContactInDanger,
			RequestRemoval:      requestRemovalFn,
			RemovalPreview:      ks.RemovalPreview,
			NetSeizedAfter:      session.NetSeizedAfter,
			RemovalOutlook:      ks.RemovalOutlookFor,
			ThresholdProposal:   ks.ThresholdProposal,
			ProposeThreshold: func(n int) error {
				if err := ks.ProposeThreshold(n); err != nil {
					return err
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return err
				}
				if d := nc.Device(); d != nil {
					d.Saved()
				}
				return nil
			},
			RaiseThreshold: func() {
				if !ks.RaiseThresholdIfDue() {
					return
				}
				if err := session.SaveSlot(ksPath); err != nil {
					client.Dbg("raise threshold: %v", err)
					return
				}
				nc.PushGraphNews(ks)
				if d := nc.Device(); d != nil {
					d.Saved()
				}
			},
			ReconfirmAsks: ks.ReconfirmAsks,
			SelfRemoval:   ks.SelfRemoval,
			AnswerSelfRemoval: func(refuse bool) error {
				if err := ks.AnswerSelfRemoval(refuse); err != nil {
					return err
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return err
				}
				if refuse {
					nc.PushGraphNews(ks)
				}
				if d := nc.Device(); d != nil {
					d.Saved()
				}
				return nil
			},
			RefusalAlerts: ks.RefusalAlerts,
			JoinAsks:      session.JoinAsks,
			JoinLine:      func(a keystore.JoinAsk) (string, bool) { return devicenet.JoinLine(ks, a) },
			RefuseJoin:    func(id []byte) error { return session.RefuseJoin(ksPath, id) },
			ReturnedAsks:  session.ReturnedAsks,
			ReturnedLine:  func(r keystore.Returned) string { return devicenet.ReturnedLine(session, r) },
			ReturnedCosign: func(r keystore.Returned) (devicenet.Cosign, bool) {
				device := nc.Device()
				if device == nil {
					return devicenet.Cosign{}, false
				}
				return device.ReturnedCosign(r), true
			},
			RemovalQuestions: func() []devicenet.RemovalQuestion {
				device := nc.Device()
				if device == nil {
					return nil
				}
				return device.RemovalQuestions(func() {
					nc.PushGraphNews(ks)
				})
			},
			KeepCosign: func(target keystore.OwnDevice) (devicenet.Cosign, bool) {
				device := nc.Device()
				if device == nil {
					return devicenet.Cosign{}, false
				}
				return device.KeepCosign(target)
			},
			HasOwnRemoval: ks.HasOwnRemoval,
			DismissCheck: func(sibling []byte) (int, time.Time) {
				device := nc.Device()
				if device == nil {
					return devicenet.DismissDirect, time.Time{}
				}
				return device.DismissCheck(sibling)
			},
			ReturnedDone: func(id []byte) error { return session.ReturnedDone(ksPath, id) },
			LeftAsks:     session.LeftAsks,
			LeftDone:     func(id []byte) error { return session.LeftDone(ksPath, id) },
			LeftCosign:   leftCosignFn,
			LeaveCode: func() string {
				d, _ := session.Devices()
				return d.LeaveCode
			},
			SelfDestroyedAsks: func() []tui.SelfDestroyedAsk {
				var out []tui.SelfDestroyedAsk
				for _, x := range ks.SelfDestroyedAsks(session.SelfDestroyedList()) {
					out = append(out, tui.SelfDestroyedAsk{DeviceID: x.DeviceID, Text: devicenet.SelfDestroyedLine(session, x)})
				}
				return out
			},
			SeizedAsks: func() []keystore.SeizedAsk { return ks.SeizedAsks(session.SeizedMarks()) },
			NoteClock:  ks.NoteClock,
			SelfDestroyedSeen: func(id []byte) error {
				ks.SelfDestroyedSeen(id)
				return session.SaveSlot(ksPath)
			},
			RefusalCosign: refusalCosignFn,
			AnswerRefusal: func(a keystore.RefusalAlert, withMe bool) error {
				if err := ks.AnswerRefusal(a, withMe); err != nil {
					return err
				}
				return session.SaveSlot(ksPath)
			},
			ReconfirmCosign:      reconfirmCosignFn,
			PendingCosigns:       pendingCosignsFn,
			RequestRequesterCode: requestRequesterCodeFn,
			CheckRequesterCode:   session.CheckRequesterCode,
			ConfirmSibling:       confirmFn,
			ConfirmCodeCh:        confirmCodeCh,
			SelfConfirmedCh:      selfConfirmedCh,
			ConfirmHintCh:        confirmHintCh,
			EnvelopesWarning: func() string {
				return devicenet.EnvelopesWarning(ks, currentCfg().SiblingUpdateEnvelopesOrDefault())
			},
			SiblingDetachedCh:    siblingDetachedCh,
			SiblingNoticeCh:      siblingNoticeCh,
			ContactRootCh:        contactRootCh,
			ContactSubstitutions: ks.ContactSubstitutions,
			ChooseContactSubstitution: func(pub []byte, id *keymodel.KeyID) (*keystore.ContactRootChange, error) {
				change, err := ks.ChooseContactSubstitution(pub, id)
				if err != nil {
					return nil, err
				}
				if r := nc.Registry(); change != nil && r != nil {
					r.RenameMember(change.OldPub, change.NewPub)
				}
				return change, session.SaveSlot(ksPath)
			},
			ContactDevicesToConfirm: ks.ContactDevicesToConfirm,
			ConfirmContactDevice: func(pub []byte, id keymodel.KeyID) error {
				if err := ks.ConfirmContactDevice(pub, id); err != nil {
					return err
				}
				return session.SaveSlot(ksPath)
			},
			RestoreAskReady:   ks.RestoreAskReady,
			RestoreAskDevices: ks.RestoreAskDevices,
			RestoreAskDone: func(keepRoot bool) {
				ks.RestoreAskDone(keepRoot)
				_ = session.SaveSlot(ksPath)
			},
			OwnFingerprint:        ks.OwnFingerprint(),
			IdentityUpdatedCh:     identityUpdatedCh,
			RootRotationAdoptedCh: rootAdoptedCh,
			AlertOpenedCh:         alertOpenedCh,
			MyMLDSAPub:            ks.MLDSAPubBytes(),
			RootRotationPending:   ks.RootRotationPendingSnapshot,
			OldIdentityPub:        ks.OldIdentityPub,
			AckRootRotationContact: func(pub []byte) bool {
				ok := ks.AckRootRotationContact(pub)
				if ok {
					_ = session.SaveSlot(ksPath)
				}
				return ok
			},
			MaybeFinalizeRootRotation: func() {
				ks.MaybeFinalizeRootRotation()
				_ = session.SaveSlot(ksPath)
			},
			StartRootSubstitution: func(seed []byte, inUse []keymodel.KeyID) (ed25519.PublicKey, []byte, []byte, error) {
				if err := ks.StartRootSubstitution(seed, inUse); err != nil {
					return nil, nil, nil, err
				}
				if err := session.SaveSlot(ksPath); err != nil {
					return nil, nil, nil, err
				}
				if d := nc.Device(); d != nil {
					d.Wake()
				}
				return ks.IdentityPubKey(), ks.MLKEMPubBytes(), ks.MLDSAPubBytes(), nil
			},
			BuildDeviceSyncAckKnock: func(addr string, targetDeviceID []byte, includeSync bool) (string, error) {
				kp := shared.KnockPayload{
					Type:            "device_sync_ack",
					FromUsername:    ks.Username,
					FromIdentityPub: ks.IdentityPubKey(),
					TargetDeviceID:  targetDeviceID,
				}
				if includeSync {
					syncData, err := devicenet.DeviceSyncData(session)
					if err != nil {
						return "", err
					}
					kp.DeviceSync = &shared.DeviceSyncPayload{SyncData: syncData}
				}
				return ks.SealKnockTo(ks.IdentityPubKey(), addr, kp)
			},
			ContactsSnapshot: func() []tui.ContactInfo {
				return convertContacts(ks.ContactsSnapshot(), ks.ContactAddress)
			},
			MergeSyncedContacts: func(data []byte) ([]byte, error) {
				rows, joined, err := devicenet.MergeSyncData(session, ksPath, currentCfg(), data, func(j keystore.SiblingJoin) { siblingNotice(devicenet.SiblingJoinedLine(j)) }, func(id []byte) {
					if d := nc.Device(); d != nil {
						d.SiblingBack(id)
					}
				})
				if device := nc.Device(); joined && device != nil {
					device.Wake()
				}
				return rows, err
			},
			BuildContactTombstoneKnock: func(addr string, rows []byte) (string, error) {
				return devicenet.ContactTombstoneKnock(ks, addr, rows)
			},
			ApplyContactTombstoneReplies: func(rows []byte) ([]byte, error) {
				var parsed []keystore.DeletedContact
				if err := json.Unmarshal(rows, &parsed); err != nil {
					return nil, err
				}
				return json.Marshal(devicenet.ApplyTombstoneReplies(session, ksPath, parsed))
			},
			BuildContactTombstoneAckKnock: func(addr string, acked []byte) (string, error) {
				return devicenet.ContactTombstoneAckKnock(ks, addr, acked)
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
					if d := nc.Device(); d != nil {
						d.Wake()
					}
				}
				return nil
			},
			NetworkCard:  networkCardFn,
			OpenEntry:    openEntryFn,
			AddDevice:    addDeviceFn,
			LeaveNetwork: leaveNetworkFn,
			RunIndoorSync: func(ctx context.Context, netPassword string, prompts devicenet.IndoorPrompts) (devicenet.IndoorOutcome, error) {
				prompts.OnSigned = func(labels []string) {
					siblingNotice(devicenet.SiblingsSignedLine(labels))
				}
				prompts.OnBacks = func(backs [][]byte) {
					if device := nc.Device(); device != nil {
						for _, id := range backs {
							device.SiblingBack(id)
						}
						device.Wake()
					}
				}
				outcome, err := devicenet.RunIndoorSync(ctx, session, ksPath, cfg, netPassword, prompts)
				if device := nc.Device(); err == nil && outcome.Result == devicenet.IndoorConfirmedPeer && device != nil {
					device.Saved()
					device.Wake()
				}
				return outcome, err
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
			VerifyFingerprintLines: ks.VerifyFingerprintLines,
			MarkContactUnverifiedByPub: func(pub []byte) error {
				if !ks.UpdateContactByPub(pub, func(c *keystore.Contact) { c.Verified = false }) {
					return errors.New(i18n.T("cli.err_contact_not_found", fmt.Sprintf("%x", pub)))
				}
				return session.SaveSlot(ksPath)
			},
		})
		if err != nil {
			nc.Disconnect()
			fatal(err.Error())
		}
		if clearAllRequested {
			// /sec-clear-all, confirmed in the TUI, unlike
			// nukeRequested/duressWipeRequested below, this terminates the
			// process: the keystore file itself must no longer exist
			// afterward, never just a swap to the duress identity.
			nc.Disconnect()
			if err := session.ObliterateAllAndWrite(ksPath); err != nil {
				client.Dbg("clear all: overwrite failed: %v", err)
			}
			wipeConfigDir(ksPath)
			os.Exit(0)
		}
		if deleteIdentity {
			err := deleteLocalIdentity(ctx, session, nc.Device(), nc.ProxyAddr(), nc.kindNow(), currentCfg().RevokeRetryLimitDuration(), ksPath, nc.Disconnect)
			nc.Disconnect()
			if err != nil {
				fatal(err.Error())
			}
			fmt.Println(i18n.T("cli.identity_deleted"))
			os.Exit(0)
		}
		if nukeRequested || duressWipeRequested {
			// This identity (ks, this iteration's session.Identity) may
			// ALREADY be the decoy, a SECOND trigger (/sec-nukex, time,
			// lock-screen duress, remote_nuke) fired after an earlier one
			// already promoted this process. The earlier trigger left only
			// the decoy slot in the file, so there is nothing left to
			// destroy or swap into. No-op, the TUI runs again on this same
			// session and hidden service, completely unchanged, printing
			// nothing: an observer must see no difference between a
			// trigger that did something and one that had nothing left to
			// do. Publishing the same hidden service again would fail
			// (the address is still published).
			if ks.IsDuress {
				goto runTUI
			}
			// Same swap sequence for every trigger, /sec-nukex, the timed
			// nuke, remote_nuke on the TARGET side (nukeRequested), and a
			// duress secret recognized at the interface lock screen while
			// the session was already active (duressWipeRequested: the
			// TUI's own armDuressWipe already runs the same device-sync
			// fan-out as cmdNukeX before setting this flag, see
			// internal/client/tui/tui.go). The file is never deleted.
			//
			// Rescue pod: always, siblings hosting this identity or not
			// (their revocations of this device are idempotent, the pod
			// does not depend on them being reachable). Assembled and
			// spawned WHILE ks is
			// still its pre-overwrite self (its real contacts), must
			// happen BEFORE OverwriteAllContacts below empties them.
			// node stays alive (never netCleanup() here): the whole
			// point of this loop is that Tor/I2P and this process never
			// stop. Covers only the identity this process ran with: the
			// other real identities in the file are closed and not
			// included here.
			// Self-alert: signed while the devices section is still
			// readable and handed to the rescue pod with the file-level
			// device key, which delivers it to the siblings with the
			// revokes' retries; the device channel goes down only once
			// the decoy is up.
			snap := keystore.BuildPodSnapshot([]*keystore.Keystore{ks}, nc.ProxyAddr(), nc.kindNow(), currentCfg().RevokeRetryLimitDuration())
			if device := nc.Device(); device != nil {
				if sa, ok := device.PrepareSelfAlert(nukeReason); ok {
					snap.SelfAlert = device.PodSelfAlert(sa)
				}
			}
			if exePath, err := os.Executable(); err == nil {
				if len(snap.Targets) > 0 || snap.SelfAlert != nil {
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
				nc.Disconnect()
				os.Exit(0)
			}
			session = promoted
			// The device channel is withdrawn once the promoted identity
			// is up; while connected its hidden service is published
			// before the interface runs again, on the SAME network, no
			// password prompt, no network restart. The previous hidden
			// service is abandoned, not torn down: never a new observable
			// signal like an onion address going dark.
			nc.SwapIdentity(promoted)
			carry.ArmSwap()
			firstRun = false
			continue
		}
		nc.Disconnect()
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
	fmt.Println("Sprache / Language / Idioma / Langue / Lingua / Limbă / Язык:")
	fmt.Println("  1. Deutsch")
	fmt.Println("  2. English")
	fmt.Println("  3. Español")
	fmt.Println("  4. Français")
	fmt.Println("  5. Italiano")
	fmt.Println("  6. Română")
	fmt.Println("  7. Русский")
	fmt.Print("Choice / Scelta [2]: ")
	switch strings.TrimSpace(readLine()) {
	case "1":
		return i18n.LangDE
	case "3":
		return i18n.LangES
	case "4":
		return i18n.LangFR
	case "5":
		return i18n.LangIT
	case "6":
		return i18n.LangRO
	case "7":
		return i18n.LangRU
	default:
		return i18n.LangEN
	}
}

// zeroBytes overwrites b with zeros so the raw bytes read by
// readSecret don't stay in the heap beyond their use, doesn't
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
		pwd1, err := readSecret()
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
		pwd2, err := readSecret()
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
		pwd1, err := readSecret()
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
		pwd2, err := readSecret()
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
		pwd1, err := readSecret()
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
		pwd2, err := readSecret()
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

	fmt.Println(i18n.T("wizard.start_choice_create"))
	fmt.Println(i18n.T("wizard.start_choice_restore"))
	for {
		fmt.Print(i18n.T("cli.preconnect_choice"))
		c := strings.TrimSpace(readLine())
		if c == "2" {
			cfg := config.Default()
			cfg.Lang = string(lang)
			session := restoreKeystore(ksPath, cfg)
			if err := config.SaveClear(cfgPath, cfg.Lang); err != nil {
				fmt.Fprintln(os.Stderr, i18n.T("wizard.warn_save_config", err))
			}
			fmt.Print(i18n.T("restore.keystore_saved", ksPath))
			return session, cfg
		}
		if c == "1" {
			break
		}
	}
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
	deviceLabel := promptDeviceLabel()
	netPassword := promptNetPassword(passwordFile, passwordIdentity, duressPasswordIdentity)

	ks, err := createIdentity(username)
	if err != nil {
		fatal(err.Error())
	}

	return createKeystoreFile(ksPath, cfgPath, lang, ks, deviceLabel, duressUsername, passwordFile, passwordIdentity, duressPasswordIdentity, netPassword)
}

// restartNetworkFn is /net-tor-restart, nil on I2P, which has no
// restart.
func restartNetworkFn(ctx context.Context, node transport.Transport, kind transport.Kind) func() error {
	if kind == transport.KindI2P {
		return nil
	}
	return func() error { return node.Restart(ctx) }
}

// promptDeviceLabel asks the name of this device, proposing the phone's
// model on Android (Termux), the hostname elsewhere. Asked only when a file is created (wizard, restore), never
// from add-identity, which adds an identity to the SAME device. Without
// a name chosen by the user, a device's only identifier is its DeviceID
// (16 random bytes), and a restored device would keep the name of the
// device the backup came from, see Keystore.DeviceLabel.
func promptDeviceLabel() string {
	defaultLabel := termuxenv.DeviceModel()
	if defaultLabel == "" {
		defaultLabel, _ = os.Hostname()
	}
	if defaultLabel == "" {
		defaultLabel = i18n.T("wizard.device_label_default_fallback")
	}
	deviceLabel := prompt(fmt.Sprintf(i18n.T("wizard.device_label_prompt"), defaultLabel))
	if deviceLabel == "" {
		deviceLabel = defaultLabel
	}
	return deviceLabel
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
	fmt.Println()
	fmt.Println(i18n.T("devices.case_one_title"))
	for _, l := range devicenet.CaseLines(1, keymodel.Threshold(1)) {
		fmt.Println("  " + l)
	}
	fmt.Println("  " + devicenet.MissingLine(1, keymodel.Threshold(1)))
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
	pwdFileBytes, err := readSecret()
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	pwdFile := string(pwdFileBytes)
	zeroBytes(pwdFileBytes)

	fmt.Print(i18n.T("cli.password_identity_prompt"))
	pwdIdentityBytes, err := readSecret()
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

	if askAddIdentityRestore() {
		addRestoredIdentity(ksPath, session)
		return
	}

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

	// The new identity joins this device's network: its network password
	// is asked every time (a duress session sets it, see AddRealIdentity).
	for {
		fmt.Print(i18n.T("backup.net_password_prompt"))
		netPwd, err := readSecret()
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		_, _, err = session.AddRealIdentity(newPasswordIdentity, string(netPwd), newKs)
		zeroBytes(netPwd)
		if errors.Is(err, keystore.ErrNetPassword) {
			printRetryError(i18n.T("tui.err_net_password_wrong"))
			continue
		}
		if err != nil {
			fatal(err.Error())
		}
		break
	}
	if err := session.SaveSlot(ksPath); err != nil {
		fatal(i18n.T("wizard.err_save_keystore", err))
	}
	fmt.Print(i18n.T("cli.identity_added", username))
}

// askAddIdentityRestore asks whether add-identity creates a new identity
// or restores an existing one; true for the restore.
func askAddIdentityRestore() bool {
	fmt.Println()
	fmt.Println(i18n.T("cli.add_identity_kind"))
	fmt.Println("  1. " + i18n.T("cli.add_identity_kind_new"))
	fmt.Println("  2. " + i18n.T("cli.add_identity_kind_restore"))
	for {
		fmt.Print(i18n.T("cli.preconnect_choice"))
		switch strings.TrimSpace(readLine()) {
		case "1":
			return false
		case "2":
			return true
		}
		exitAtEOF()
	}
}

// addRestoredIdentity restores an identity from its 24 words and the
// backup, if any, into the file at ksPath, which already hosts the
// session's identity: the new slot's password, this device's network
// password (the device already belongs to its sibling network, the
// backup's invitation is not used), the address book with its decoy
// mirrors.
func addRestoredIdentity(ksPath string, session *keystore.UnlockedSlot) {
	var ks *keystore.Keystore
	for ks == nil {
		ks = askBackupSource(askMnemonic())
	}
	stillHave, _ := askRestoreDevices(ks, false)

	cfg := sessionSettings(session, configPath(ksPath))
	netKind, err := transport.ParseKind(cfg.Net)
	if err != nil {
		netKind = transport.KindTor
	}
	ks.SetNetKind(netKind)
	fmt.Print(i18n.T("restore.net_address", ks.OwnAddress()))

	fmt.Println()
	fmt.Println(i18n.T("wizard.identity_password_intro"))
	newPasswordIdentity := promptNewKeystorePassword()
	if !session.PasswordIdentityAvailable(newPasswordIdentity) {
		fatal(i18n.T("keystore.err_identity_password_collision"))
	}
	decoy := func(existingFirstNames map[string]bool) keystore.Contact {
		return devicenet.DecoyContact(cfg, existingFirstNames)
	}
	for {
		fmt.Print(i18n.T("backup.net_password_prompt"))
		netPwd, err := readSecret()
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		err = session.AddRestoredIdentity(ksPath, newPasswordIdentity, string(netPwd), ks, decoy)
		zeroBytes(netPwd)
		if errors.Is(err, keystore.ErrNetPassword) {
			printRetryError(i18n.T("tui.err_net_password_wrong"))
			continue
		}
		if err != nil {
			fatal(i18n.T("wizard.err_save_keystore", err))
		}
		break
	}
	fmt.Print(i18n.T("cli.identity_restored", ks.Username))
	if stillHave {
		fmt.Println()
		fmt.Println(devicenet.SelfToConfirmLine(false, "/net-indoor-sync", "/dev-confirm"))
	}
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
// mirror type (tui.ContactInfo), NetAddr from addressFromPub (the
// address of the contact's first valid device, never persisted on
// Contact).
func convertContacts(contacts []keystore.Contact, addressFromPub func([]byte) string) []tui.ContactInfo {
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
			InDanger:        c.InDanger(),
			IntroducedByPub: c.IntroducedByPub,
			MLKEMPub:        c.MLKEMPub,
			MLDSAPub:        c.MLDSAPub,
			KnownDevicePub:  c.KnownDevicePub,
		})
	}
	return out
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
	path := pickOneFile()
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
	pwd1, err := readSecret()
	fmt.Println()
	if err != nil {
		fatal(i18n.T("common.err_read_password", err))
	}
	fmt.Print(i18n.T("common.password_confirm_prompt"))
	pwd2, err := readSecret()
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

	sendAnimatedQRLoop(payload, "cli.qr_send_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration(), cfg.QRMaxBlockSizeOrDefault())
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
// argument. Each frame carries the largest block whose QR fits the
// terminal (two modules per row, ToSmallString, the status line below
// it), at most maxBlock.
func sendAnimatedQRLoop(payload []byte, introMsgKey string, frameDelay, timeout time.Duration, maxBlock int) {
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		cols, rows = 80, 24
	}
	sender, err := qroptical.NewSender(payload, qroptical.BlockSizeFor(min(cols, 2*(rows-2)), qrcode.Medium, maxBlock))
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
		q, err := qrscan.EncodeVerified(text, qrcode.Medium)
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
	lastFrames := -1
	scanErr := qrscan.ScanCameraContinuous(ctx, nil, func(text string) bool {
		recv.AddFrameText(text)
		known, total := recv.Progress()
		if frames := recv.Frames(); total > 0 && frames != lastFrames {
			lastFrames = frames
			fmt.Print(i18n.T("cli.qr_receive_progress", frames, known, total))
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
	pwd, err := readSecret()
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

// pickOneFile asks for a file with the filesystem browser, starting at
// the home directory, until a single file is chosen; "" when the user
// cancels.
func pickOneFile() string {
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

// stdinEOF is set once standard input is closed: a question asked again
// in a loop would otherwise spin forever on empty answers.
var stdinEOF bool

func readLine() string {
	line, err := stdinReader.ReadString('\n')
	if err != nil {
		stdinEOF = true
	}
	return strings.TrimRight(line, "\r\n")
}

// exitAtEOF ends the program when standard input is closed, before a
// question is asked again.
func exitAtEOF() {
	if stdinEOF {
		fatal(i18n.T("restore.err_interrupted"))
	}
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

// identityQRContent builds the identity URI shown as QR:
// nu://username/card (client.IdentityURI). It exceeds a single QR frame's
// capacity: printAndSaveQR falls back to multi-QR, reusing the chunking of
// backup/sync (keystore.ChunkBlob/AssembleQRMulti).
func identityQRContent(username, card string) string {
	return client.IdentityURI(username, card)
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
		backupSaveBin(session, ksPath, invite)
	} else {
		backupSaveQRAnimated(session, invite, sessionSettings(session, configPath(ksPath)))
	}
	fmt.Println()
}

// promptBackupInvite asks this device's network password and returns
// the invitation the backup carries. A duress session asks the same and
// returns none.
func promptBackupInvite(session *keystore.UnlockedSlot, ksPath string) *keystore.Invite {
	for {
		fmt.Print(i18n.T("backup.net_password_prompt"))
		pwd, err := readSecret()
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		invite, signed, err := backupInvite(session, ksPath, string(pwd))
		zeroBytes(pwd)
		if errors.Is(err, keystore.ErrNetPassword) {
			printRetryError(i18n.T("tui.err_net_password_wrong"))
			continue
		}
		if err != nil {
			fatal(i18n.T("backup.err_backup", err))
		}
		if signed != "" {
			fmt.Println(signed)
		}
		return invite
	}
}

// backupInvite makes the invitation a full backup carries, opened with the
// device network password, announces it to the siblings and signs them;
// signed is the line naming the siblings signed, "" if none. The decoy
// identity carries no invitation and checks no password.
func backupInvite(session *keystore.UnlockedSlot, ksPath, netPassword string) (invite *keystore.Invite, signed string, err error) {
	if session.Identity.IsDuress {
		return nil, "", nil
	}
	inv, err := session.NewInvite(netPassword)
	if err != nil {
		return nil, "", err
	}
	// The siblings learn the backup at the next start of the device
	// channel, and note when it arrived.
	if err := session.AnnounceInvite(ksPath, inv); err != nil {
		return nil, "", err
	}
	if labels := devicenet.SignSiblings(session, ksPath, netPassword); len(labels) > 0 {
		signed = devicenet.SiblingsSignedLine(labels)
	}
	return &inv, signed, nil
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
	sendAnimatedQRLoop(data, "cli.qr_animated_backup_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration(), cfg.QRMaxBlockSizeOrDefault())
}

// backupSaveBin writes the full backup as an encrypted file named after
// the date, this device's network position and the name asked for the
// identity (keystore.BackupFileName), proposing the last one used.
func backupSaveBin(session *keystore.UnlockedSlot, ksPath string, invite *keystore.Invite) {
	data, err := session.ExportBackupFile(invite)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_export", err))
		return
	}
	def := session.BackupNameDefault()
	name := prompt(i18n.T("backup.name_prompt", def))
	if name == "" {
		name = def
	}
	name = keystore.SanitizeBackupName(name)
	outPath := keystore.BackupFileName(time.Now(), name)
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_write_file", err))
		return
	}
	if err := session.SaveBackupName(ksPath, name); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.err_save_keystore", err))
	}
	fmt.Print(i18n.T("backup.file_saved", outPath))
	fmt.Println(i18n.T("backup.keep_safe_hint"))
	fmt.Println(i18n.T("backup.restore_needs_both_hint"))
}

// ── nuke ─────────────────────────────────────────────────────────────────────

// secureWipeDirFiles lists every regular file present directly in dir
// (non-recursive, Neutrino never creates subdirectories inside the
// config dir). Used by wipeConfigDir so it doesn't limit itself to
// keystore+config.json by name: the same directory can also hold
// tor_bridges, identity-qr-*.png (one per identity in the keystore), and
// any keystore backups the user saved there
// (neutrino-backup-*.bin/.png/.chunk),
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
// decoy's (every real identity, the triggering one included, and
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

// leaveTimeout bounds the delivery of the identity's last update to the
// siblings when an identity is deleted from this device; what is not
// delivered stays queued in the devices section.
const leaveTimeout = 30 * time.Second

// deleteLocalIdentity deletes the open identity from this device
// (/sec-del-local-identity). While the network is up: this device
// revokes itself in the identity (BuildPodSnapshot), the siblings
// hosting the identity get the revocation with its state
// (LeaveIdentity), and the rescue pod carries it to every device of the
// contacts; for the file's last identity the self-alert takes this
// device out of the sibling network, carrying the revocation to the
// identity's other devices. Then disconnect closes the network and the
// device channel, the slot is overwritten and goes back to the growth
// pool (DeleteOwnSlot), and for the file's last identity every file of
// the device but config.json is wiped. The decoy session is always the
// file's last identity, with nothing to revoke: every slot is
// overwritten before the wipe.
func deleteLocalIdentity(ctx context.Context, session *keystore.UnlockedSlot, device *devicenet.Channel, proxyAddr string, netKind transport.Kind, retryLimit time.Duration, ksPath string, disconnect func()) error {
	st := session.LocalIdentityStatus()
	if session.Identity.IsDuress {
		disconnect()
		if err := session.ObliterateAllAndWrite(ksPath); err != nil {
			client.Dbg("delete identity: overwrite failed: %v", err)
		}
		wipeConfigDir(ksPath, configPath(ksPath))
		return nil
	}
	snap := keystore.BuildPodSnapshot([]*keystore.Keystore{session.Identity}, proxyAddr, netKind, retryLimit)
	if device != nil {
		if st.Last {
			if sa, ok := device.PrepareSelfAlert(keystore.SelfReasonDeleted); ok {
				snap.SelfAlert = device.PodSelfAlert(sa)
			}
		} else {
			if err := session.SaveSlot(ksPath); err != nil {
				return err
			}
			lctx, cancel := context.WithTimeout(ctx, leaveTimeout)
			device.LeaveIdentity(lctx)
			cancel()
		}
	}
	if len(snap.Targets) > 0 || snap.SelfAlert != nil {
		if exePath, err := os.Executable(); err == nil {
			if perr := spawnPod(exePath, []string{"__pod"}, nil, snap); perr != nil {
				client.Dbg("rescue pod: start failed: %v", perr)
			}
		}
	}
	disconnect()
	err := session.DeleteOwnSlot(ksPath)
	if st.Last {
		if err != nil {
			client.Dbg("delete identity: overwrite failed: %v", err)
		}
		wipeConfigDir(ksPath, configPath(ksPath))
		return nil
	}
	return err
}

// wipeConfigDir overwrites and deletes every file in ksPath's directory
// keystore, config.json, tor_bridges, any backup/QR file saved there,
// and any future file with the same need, then removes the now-empty
// directory itself. Falls back to just the keystore and its config file
// if enumerating the directory fails. Called only after an
// explicit, confirmed action (/sec-clear-all, the deletion of the
// file's last identity), never by a nuke trigger, which must never
// delete the file (see runNukeOverwriteInPlace above). The files in
// keep stay, and with them the directory.
func wipeConfigDir(ksPath string, keep ...string) {
	configDir := filepath.Dir(ksPath)

	paths, err := secureWipeDirFiles(configDir)
	if err != nil {
		paths = []string{ksPath, configPath(ksPath)}
	}
	for _, path := range paths {
		if slices.Contains(keep, path) {
			continue
		}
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
	// A restored file starts from the default settings: the backup never
	// carries the encrypted settings section.
	restoreKeystore(ksPath, config.Default())
	fmt.Print(i18n.T("restore.keystore_saved", ksPath))
}

// askMnemonic asks the 24 words, on one line or one per line, until they
// are 24 and valid; a wrong answer asks again, never exits.
func askMnemonic() []string {
	for {
		fmt.Println()
		fmt.Println(i18n.T("restore.enter_mnemonic"))
		fmt.Print("> ")
		words := strings.Fields(readLine())
		if len(words) == 0 && !stdinEOF {
			// one-word-per-line mode; an empty word ends it
			for i := range 24 {
				fmt.Print(i18n.T("restore.word_prompt", i+1))
				w := strings.TrimSpace(readLine())
				if w == "" {
					break
				}
				words = append(words, w)
			}
		}
		exitAtEOF()
		if len(words) != 24 {
			printRetryError(i18n.T("common.err_need_24_words", len(words)))
			continue
		}
		if _, err := keystore.SeedFromMnemonic(words); err != nil {
			printRetryError(i18n.T("restore.err_from_words", err))
			continue
		}
		return words
	}
}

// askBackupSource asks where the backup comes from (file picked in the
// filesystem browser, animated QR, or none: identity only) and imports
// it; a cancelled browser, an unreadable file or a failed scan go back to
// the choice, never exit. nil only when the words do not open the backup
// chosen and the user should type them again.
func askBackupSource(words []string) *keystore.Keystore {
	for {
		fmt.Println(i18n.T("restore.source_title"))
		fmt.Println(i18n.T("restore.option_bin"))
		fmt.Println(i18n.T("restore.option_qr_animated"))
		fmt.Print(i18n.T("restore.choice_prompt_identity_only"))
		choice := strings.TrimSpace(readLine())
		exitAtEOF()
		switch choice {
		case "1", "2":
			var data []byte
			if choice == "1" {
				path := pickOneFile()
				if path == "" {
					fmt.Println(i18n.T("common.cancelled"))
					continue
				}
				b, err := os.ReadFile(path)
				if err != nil {
					printRetryError(i18n.T("common.err_read_file", err))
					continue
				}
				data = b
			} else {
				b, err := receiveAnimatedQR(config.Default().QRScanTimeoutDuration())
				if err != nil {
					printRetryError(err.Error())
					continue
				}
				data = b
			}
			ks, err := keystore.ImportFromBackupFile(words, data)
			if err != nil {
				printRetryError(i18n.T("restore.err_from_file", err))
				continue
			}
			fmt.Print(i18n.T("restore.full_restore_done", len(ks.LiveContacts())))
			return ks
		default:
			username := prompt(i18n.T("common.username_prompt"))
			for username == "" {
				exitAtEOF()
				printRetryError(i18n.T("common.err_username_required"))
				username = prompt(i18n.T("common.username_prompt"))
			}
			ks, err := keystore.ImportFromMnemonic(words, username)
			if err != nil {
				printRetryError(i18n.T("restore.err_from_words", err))
				return nil
			}
			fmt.Println(i18n.T("restore.identity_recovered"))
			return ks
		}
	}
}

// restoreKeystore asks the 24 words, the backup if any, the state of the
// identity's other devices and the new passwords, and creates the file
// at ksPath with settings cfg.
func restoreKeystore(ksPath string, cfg config.Config) *keystore.UnlockedSlot {
	var ks *keystore.Keystore
	for ks == nil {
		ks = askBackupSource(askMnemonic())
	}
	stillHave, joined := askRestoreDevices(ks, true)

	netKind, err := transport.ParseKind(cfg.Net)
	if err != nil {
		netKind = transport.KindTor
	}
	ks.SetNetKind(netKind)
	addr := ks.OwnAddress()
	fmt.Print(i18n.T("restore.net_address", addr))

	fmt.Println()
	fmt.Println(i18n.T("wizard.file_password_intro"))
	pwdFile := promptNewKeystorePassword()
	fmt.Println()
	fmt.Println(i18n.T("wizard.identity_password_intro"))
	pwdIdentity := promptNewKeystorePassword()

	duressUsername, duressPasswordIdentity := promptDuressSetup(pwdIdentity)
	deviceLabel := promptDeviceLabel()
	netPassword := promptNetPassword(pwdFile, pwdIdentity, duressPasswordIdentity)
	// keystore.New directly, not createIdentity: see runWizard's own
	// identical comment, the decoy never publishes a QR here either.
	duress, err := keystore.New(duressUsername)
	if err != nil {
		fatal(i18n.T("wizard.err_identity_key", err))
	}
	ks.SetDeviceLabel(deviceLabel)
	duress.SetDeviceLabel(deviceLabel)

	contacts := ks.TakeLiveContacts()
	session, err := keystore.CreateFile(ksPath, pwdFile, pwdIdentity, duressPasswordIdentity, netPassword, ks, duress, mustMarshalSettings(cfg))
	if err != nil {
		fatal(i18n.T("cli.err_save_keystore", err))
	}
	decoyCfg := cfg
	decoyCfg.Lang = config.LoadLang(configPath(ksPath))
	if err := session.RestoreAddressBook(ksPath, contacts, func(existingFirstNames map[string]bool) keystore.Contact {
		return devicenet.DecoyContact(decoyCfg, existingFirstNames)
	}); err != nil {
		fatal(i18n.T("cli.err_save_keystore", err))
	}
	if stillHave {
		// This device is to confirm on the others: how.
		fmt.Println()
		fmt.Println(devicenet.SelfToConfirmLine(joined, "/net-indoor-sync", "/dev-confirm"))
	}
	return session
}

// askRestoreDevices asks whether another device of the identity is
// left. Yes (stillHave): with origin, this device joins its siblings,
// with the network password of the device that made the backup when
// that device still exists (skippable: the device then stays out of the
// sibling network; joined
// reports it entered). No: the questions on the state of the identity's
// devices come once the contacts have answered.
func askRestoreDevices(ks *keystore.Keystore, origin bool) (stillHave, joined bool) {
	fmt.Println()
	fmt.Println(i18n.T("restore.still_have_device"))
	fmt.Println(i18n.T("restore.still_have_device_yes"))
	fmt.Println(i18n.T("restore.still_have_device_no"))
	for {
		fmt.Print(i18n.T("cli.preconnect_choice"))
		switch strings.TrimSpace(readLine()) {
		case "1":
			ks.RestoredWithOthers()
			if !origin {
				return true, false
			}
			return true, promptOriginNetPassword(ks)
		case "2":
			ks.RestoredAllLost()
			fmt.Println(i18n.T("restore.all_lost_note"))
			return false, false
		}
	}
}

// promptOriginNetPassword asks, when the backup can bring this device
// into the sibling network of the device that made it, whether that
// device still exists and then its network password; no, or an empty
// password, skips it. Reports whether the device enters the sibling
// network.
func promptOriginNetPassword(ks *keystore.Keystore) bool {
	label, ok := ks.BackupOrigin()
	if !ok {
		return false
	}
	fmt.Println()
	fmt.Println(i18n.T("restore.origin_exists", label))
	fmt.Println(i18n.T("restore.still_have_device_yes"))
	fmt.Println(i18n.T("restore.origin_exists_no"))
	for answered := false; !answered; {
		fmt.Print(i18n.T("cli.preconnect_choice"))
		switch strings.TrimSpace(readLine()) {
		case "1":
			answered = true
		case "2":
			return false
		}
		exitAtEOF()
	}
	fmt.Println()
	fmt.Println(i18n.T("restore.origin_net_password_intro", label))
	for {
		fmt.Print(i18n.T("restore.origin_net_password_prompt"))
		pwd, err := readSecret()
		fmt.Println()
		if err != nil {
			fatal(i18n.T("common.err_read_password", err))
		}
		if len(pwd) == 0 {
			fmt.Println(i18n.T("restore.origin_skipped"))
			return false
		}
		err = ks.OpenBackupInvite(string(pwd))
		zeroBytes(pwd)
		if err == nil {
			return true
		}
		printRetryError(i18n.T("tui.err_net_password_wrong"))
	}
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

	content := identityQRContent(ks.Username, ks.CardOf(nil))
	sendAnimatedQRLoop([]byte(content), "cli.qr_animated_identity_intro", cfg.QRFrameDelayDuration(), cfg.QRFountainDisplayTimeoutDuration(), cfg.QRMaxBlockSizeOrDefault())
}
