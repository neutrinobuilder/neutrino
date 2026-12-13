// Package appstate is the Android app state shared by the screens: the
// unlocked session and identity, wizard answers, navigation, received files
// and the lock gate.
package appstate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/server"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// State collects the data that wizard/unlock/bootstrap build up in sequence,
// and the session state the pages and the background goroutines share.
type State struct {
	Win fyne.Window
	Nav *Navigator

	// Ctx is the context of the current UNLOCKED session (set in main.go,
	// then recreated by screens.doQuit after every /quit), used for the
	// local WS server, the knock forwarder, and the periodic probe cycle,
	// which must outlive completion of the bootstrap itself. NEVER pass the
	// context.WithTimeout(3*time.Minute) used by screens/bootstrap.go here,
	// which bounds only the WAIT for the bootstrap: that context's
	// cancellation, triggered by BuildBootstrap's own goroutine returning
	// and running its deferred cancel(), would tear the server down
	// seconds after bootstrap completes. Cancel is the paired function:
	// cancelling it shuts down Tor (exec.CommandContext terminates it),
	// the WS server, and the probe cycle in one call, see netboot.Start.
	// screens.doQuit calls it, then replaces the Ctx/Cancel pair with a
	// fresh one (context.Background()), ready for a possible new
	// BuildBootstrap in the same process after a new unlock: Ctx must
	// never be left permanently cancelled, or a second start would die
	// instantly.
	Ctx    context.Context
	Cancel context.CancelFunc

	// ServiceCtx/ServiceCancel are the lifetime of the knock forwarder and
	// the probe cycle of the identity currently published
	// (netboot.publishIdentity), a child of Ctx: ServiceCancel stops them
	// leaving the network running, and ServiceCtx is done as well once
	// the network stops.
	ServiceCtx    context.Context
	ServiceCancel context.CancelFunc

	// NetCancel stops the running network (Tor/I2P, server, device
	// channel, probe cycles), a child of Ctx started by the connection;
	// nil while not connected. netboot.Stop calls it.
	NetCancel context.CancelFunc
	// ConnectingPage is the progress page of the connection in progress,
	// shown again by the network button until the connection ends; nil
	// otherwise. Touched only on the UI goroutine.
	ConnectingPage fyne.CanvasObject

	// Session is the slot unlocked for this session (keystore.LoadAndUnlock
	// or keystore.CreateFile), KS its identity (Session.Identity). Both are
	// set together by SetSession and cleared together by ClearSession.
	Session *keystore.UnlockedSlot
	KS      *keystore.Keystore
	KsPath  string

	// Device is this device's side of the sibling network, started by
	// netboot for a real identity once per network and stopped by a nuke
	// trigger; nil otherwise. OnRemoteNuke runs when a sibling sends this
	// device a remote_nuke command.
	Device       *devicenet.Channel
	OnRemoteNuke func()
	// ShowAlerts asks the interface to show the alert popup for the open
	// alerts this device has not marked done; it runs on the device
	// channel's goroutines.
	ShowAlerts func()
	// OnConfirmCode shows a confirmation code a sibling asked this device
	// for, with the requester's name; runs on the device channel's
	// goroutines.
	OnConfirmCode func(from, code string)
	// OnSelfConfirmed reports that a sibling confirmed this device: it is
	// now valid in its network and in the open identity; runs on the
	// device channel's goroutines.
	OnSelfConfirmed func()
	// OnConfirmHint names a sibling to confirm here that every device
	// valid here holds valid; runs on the device channel's goroutines.
	OnConfirmHint func(label string)

	// Draft collects the first-run wizard's answers (new identity or
	// restore) until screens.BuildWizardDone creates the file.
	Draft *WizardDraft

	// AddRoomTab registers a real room (invited/accepted) as a permanent
	// shell button, injected by screens.BuildShell (sole owner of
	// buttons/setActive/outlet). An open room behaves like
	// Console/Contacts/… (button always visible, one tap to show it, never
	// a sub-page with a "←" arrow to go back/close it: leaving a room is
	// an explicit command, not "go back"). If a room with the same
	// groupID is already registered, re-activates that button instead of
	// duplicating it.
	AddRoomTab func(groupID string, build func() fyne.CanvasObject)

	// RemoveRoomTab deactivates a real room's button from the shell: the
	// Android equivalent of /grp-exit (tui.go: cmdExit), injected by
	// screens.BuildShell alongside AddRoomTab. The caller must have already
	// closed the connection (GracefulClose+Cancel on chat.RoomState): this
	// function only touches the UI (button/row), never the network. If the
	// removed button was the active one, Console becomes the active page.
	RemoveRoomTab func(groupID string)

	// Fields populated by netboot.Start: transport network + local WS server,
	// the same sequence as cmd/main.go:runMain.
	Transport transport.Transport
	Registry  *server.RoomRegistry
	KnockCh   chan shared.KnockPayload
	MyAddr    string
	LocalHost string
	LocalPort int

	// PublishRootHiddenService publishes a NEW hidden service under st.KS's
	// CURRENT root and starts a second server.RunOnListener on it, sharing
	// the same Registry/KnockCh/config as the startup listener, used by
	// security.StartRootRotation/AdoptRootRotation. The old listener stays
	// active (no explicit teardown, same principle as the desktop port
	// cmd/main.go:publishRootHiddenService): online contacts migrate
	// immediately, offline ones will on their return. Populated by
	// netboot.Start: security cannot import netboot (netboot already
	// imports security), so the closure lives there and travels as a
	// field.
	PublishRootHiddenService func() (string, error)

	// listenerSilenceMu/currentListenerSilence: application-level silencing
	// flag (server.ServerConfig.Silenced) for the single listener active at
	// boot (netboot.Start), NEVER an actual shutdown of the onion service.
	// appStartedMu/appStarted/pendingStart: back RunOnceStarted, see below,
	// needed because the very first screen (screens.BuildUnlock, if the
	// keystore already exists) is built by st.Nav.Push in main.go BEFORE
	// w.ShowAndRun(): in that window fyne.Do() does not queue at all (mobile
	// driver, DoFromGoroutine: if queuedFuncs is nil it runs fn()
	// immediately, synchronously, before Navigator.show has called
	// SetContent) and Canvas().Focus()/the virtual keyboard silently abort
	// because drv.app is still nil ("Cannot show keyboard before app is
	// running", internal/driver/mobile/keyboard.go): a direct fyne.Do,
	// called in that window, is not enough.
	appStartedMu sync.Mutex
	appStarted   bool
	pendingStart []func()

	listenerSilenceMu      sync.Mutex
	currentListenerSilence *atomic.Bool

	// Progress is the shared registry of ALL file transfers, across every
	// room, equivalent to the desktop TUI's global "File" tab (tui.go:
	// isFiles, a single registry for the whole process, not one per room).
	// Created once in main.go and passed to every chat.RoomState
	// (screens/roomconnect.go) rather than a new one per room: transfer IDs
	// are unique by design, no risk of collision across rooms.
	Progress *chat.ProgressRegistry

	// receivedFiles are the received files still to save
	// (receivedfiles.go), with the Files page's change callback.
	receivedMu          sync.Mutex
	receivedFiles       []*ReceivedFile
	receivedSeq         uint64
	onReceivedChanged   func()
	onFileProgress      func() // the Files page, any room's transfer progress
	onReceivedIndicator func()
	// recvAsking is true while the question about a received file, or
	// its save page, is open: the next file waits for its answer.
	recvAsking        bool
	onReceivedCleared func()

	// NetworkName is "Tor" or "I2P" depending on which transport network
	// netboot.Start started: title of the Network screen
	// (screens/network_log.go), equivalent to the desktop TUI's
	// netTabLabel/p.NetworkName (tui.go). Written once before any
	// goroutine that reads it starts, like every other field above.
	NetworkName string

	// Config is the session's settings, read from the keystore's encrypted
	// settings section at unlock (netboot.LoadSettings), backs the
	// Advanced Settings screen (screens/advanced_settings.go). Same
	// convention as lang/net (Preferences): written once before any reader
	// starts, never hot-reloaded: a change from that screen only writes
	// the file, taking effect on the app's next restart.
	Config config.Config

	// knockMu protects pendingKnocks/onKnock: the forwarder started by
	// netboot.Start runs for the app's whole lifetime on a goroutine
	// independent of whichever screen is visible (the user might not be on a
	// room screen when an invite arrives), so incoming knocks are buffered
	// here, never lost.
	knockMu       sync.Mutex
	pendingKnocks []shared.KnockPayload
	onKnock       func()

	// inviteMu protects the queue of room invites STILL TO BE DECIDED
	// (accept/reject), distinct from pendingKnocks above, which is just the
	// arrival buffer drained immediately by TakePendingKnocks; one popup at
	// a time is shown from it (NextInvite/InviteDialogClosed). Corresponds
	// to m.pendingKnocks on desktop (tui.go), GroupID as key.
	inviteMu      sync.Mutex
	inviteQueue   []shared.KnockPayload
	inviteShowing bool

	// pendingInvites, equivalent of tui.go:model.pendingInvites: an invite
	// (inviteSelectedBtn/inviteBtn in contacts.go, recallSavedGroup in
	// groups.go, reinviteMember/addMember in groupmembers.go) toward one or
	// more contacts with no valid device known yet is never a hard error:
	// QueuePendingInvite immediately triggers a probe round and queues the
	// actual invite here, run automatically by RetryPendingInvites (see
	// RetryQueued) as soon as ALL involved contacts have a valid device. Bound by
	// st.Config.InviteQueueTimeoutDuration(), swept by SweepExpiredPendingInvites, called by security.Once at
	// the end of every periodic probe cycle, not by a dedicated ticker.
	pendingInvitesMu sync.Mutex
	pendingInvites   []*PendingInvite
	pendingJoins     []*PendingJoin

	// consoleLines is the global "Console" log (equivalent to the desktop
	// TUI's tab of the same name, tui.go: boot log + errors not tied to a
	// single screen), fed here by bootstrap progress (screens/bootstrap.go)
	// and by every error shown with ShowCopyableError, so nothing is lost
	// even if the user wasn't on the right screen when it appeared.
	consoleMu    sync.Mutex
	consoleLines []consoleEntry
	// consoleMax: lines the Console keeps (SetConsoleMaxLines), guarded
	// by consoleMu.
	consoleMax int
	// bootHeaderDone: the version and component lines of the boot are
	// already in this Console (TakeBootHeader), guarded by consoleMu.
	bootHeaderDone bool
	onConsole      func()

	// debugMu/debugOn/debugCh: Android equivalent of /pgm-debug on|off (tui.go,
	// cmdDebug): internal/client exposes dbg()/SetDebug, used throughout the
	// client package shared with Android (chat.RoomState wraps
	// client.Client). Unlike desktop (where /pgm-debug is restricted to the
	// console tab, but its STATE is process-global regardless: debug
	// messages arrive independently of which tab is active, only their
	// display is confined to the console tab), the toggle here lives in
	// appstate.State rather than as a local variable of BuildConsole: the
	// Console page is rebuilt from scratch on every visit
	// (Nav.Replace/Push), so a local variable would lose the state and,
	// worse, orphan the previous channel's reader goroutine forever.
	debugMu sync.Mutex
	debugOn bool
	debugCh chan string

	// compactMu/compactOn: Android equivalent of /pgm-compact on|off (tui.go,
	// cmdCompact). Lives here rather than as a local variable of
	// BuildConsole, for the same reason as debugOn above and because
	// /pgm-compact is typeable from Console (dispatchGlobalCommand,
	// screens/console.go) as well as from the "Compact" button: the function
	// handling the text command has no access to BuildConsole's local
	// closure, so both read and write this state. Same as desktop
	// (model.compactMode, a persistent field, NEVER reset on every visit to
	// the console tab).
	compactMu sync.Mutex
	compactOn bool

	// activeTab identifies which shell button is shown RIGHT NOW:
	// "console", or any other name passed to setActive in screens/shell.go
	// (for real rooms, the GroupID), equivalent to model.active on
	// desktop. Used ONLY to decide whether to light up Console's "unread"
	// indicator below: an error arriving while the user is already looking
	// at that tab must not light up anything.
	activeTabMu sync.Mutex
	activeTab   string

	// probingMu/probing track whether a contact probe cycle
	// (security.Once) is already running, equivalent to model.probing on
	// desktop (tui.go). Without this guard, three independent entry points
	// (RunProbeLoop every minute, /cnt-active from Console, "Probe contacts
	// now" from Security) could run several cycles in parallel with no
	// indication, unlike desktop, which shows "probe already in
	// progress…" (tui.probe_in_progress) when /cnt-active arrives while
	// model.probing is already true.
	probingMu sync.Mutex
	probing   bool

	// probeNow, see SetProbeNow. Nil until netboot.Start has populated it
	// (e.g. in tests that don't go through it): QueuePendingInvite treats
	// that case as a no-op, the invite is still queued regardless.
	probeNow func()

	// navigateTabCB, when set (screens/shell.go, BuildShell), updates the
	// highlighted shell button for one of the fixed tabs
	// (console/network/contacts/groups/files): that highlighting lives ONLY
	// in shell.go's setActive closure, unreachable from outside it.
	// Navigation to one of those pages started ELSEWHERE (e.g. the
	// contact/group choice popups in console.go, which call Nav.Replace/Push
	// on BuildContacts/buildContactDetail without going through the shell's
	// "Contacts" button) goes through NavigateTab below, the only place from
	// which to call this hook, so the highlighted button always matches the
	// visible page.
	navigateTabMu sync.Mutex
	navigateTabCB func(tab string)

	// consoleAlert is Console's "unread" indicator, equivalent of
	// model.tabs[...].hasError (tui.go: "true = an error was written here
	// while the tab wasn't active"). Read by the 1s ticker already present
	// in shell.go (the same one driving the Tor indicator) to color the
	// button, NEVER a separate Icon like the Tor indicator: coloring the
	// whole button via Importance (WarningImportance/DangerImportance) is
	// enough here, which doesn't suffer from the forced Icon recoloring
	// inside a Button and requires no layout recomposition.
	consoleAlertMu sync.Mutex
	consoleAlertOn bool

	// roomAlertOn is the per-room equivalent of consoleAlertOn above, keyed
	// by GroupID, equivalent of roomTab.unread (tui.go), reduced here to a
	// bool (Android lights up/turns off an indicator on the room button,
	// rather than showing a counter). Populated by screens.ConnectRoom via
	// chat.RoomState.OnChatMessage (a "type":"message" frame arriving while
	// that room isn't st.ActiveTab()), read by the same 1s ticker in
	// shell.go that already recolors Console.
	roomAlertMu sync.Mutex
	roomAlertOn map[string]bool

	// networkLines is the raw log of the Tor/I2P process (equivalent to the
	// desktop TUI's "Network"/torTab tab, fed there by p.TorLogCh): a single
	// reader for the whole life of the process (netboot.Start), never
	// drained directly by a screen: Transport.LogCh() is a single channel,
	// multiple concurrent readers would split the lines between them
	// instead of each seeing all of them.
	networkMu    sync.Mutex
	networkLines []string
	onNetwork    func()

	// networkRefreshPending coalesces AppendNetworkLog notifications into AT
	// MOST one queued fyne.Do(refresh) at a time. The gate "only if the
	// Network page is the active one RIGHT NOW" is not enough by itself,
	// because it stays true with the app in the BACKGROUND (nothing changes
	// ActiveTab while the app isn't in the foreground), and Fyne's UI thread
	// does not drain its queue while the app is suspended: with I2P active
	// (dozens of lines per second), one fyne.Do per line would pile up
	// thousands of calls to run before the next tab change. With this flag,
	// the FIRST incoming line schedules a fyne.Do and raises the flag; every
	// subsequent line, until that refresh has actually run
	// (NetworkRefreshStarting, called by refresh() as the very first thing
	// while ALREADY on the UI thread), just goes into the buffer: no more
	// than ONE fyne.Do is ever pending.
	networkRefreshPending bool

	// openRooms registers every real connected room (invited/accepted,
	// indexed by GroupID), each room has its own independent
	// context.WithCancel(context.Background()) (screens.ConnectRoom):
	// nothing would ever close it by cancelling only State.Ctx. Populated
	// by screens.ConnectRoom on creation, removed by
	// screens.confirmLeaveRoom (voluntary exit, /grp-exit), and cleared
	// entirely by screens.doQuit (/quit) after closing each connection.
	openRoomsMu sync.Mutex
	openRooms   map[string]*chat.RoomState
	// joiningRooms: rooms whose first connection is in progress
	// (screens.ConnectRoom), not yet in openRooms.
	joiningRooms map[string]bool

	// torIn is the equivalent of m.torIn in the desktop TUI (tui.go:
	// torInMsg): becomes true on first receipt of a "self_probe" knock:
	// sent to oneself via security.SelfProbe and routed here by
	// security.Dispatch(k.Type == "self_probe"), proof that one's own
	// hidden service is reachable from the OUTSIDE too, not just that Tor
	// has outbound circuits (Transport.HasCircuits(), which is "out", not
	// "in"). Reset to false when circuits are lost (security.
	// RunTorHealthLoop → ResetTorIn, equivalent of desktop's "circuits lost:
	// reset inbound too", tui.go: case torProbeResultMsg).
	torInMu sync.Mutex
	torIn   bool
	torInAt time.Time // arrival of the latest inbound knock
	onTorIn func()

	// torOut is the Android equivalent of m.torUp in the desktop TUI: true if
	// Tor has at least one usable circuit, maintained in the background by
	// security.RunTorHealthLoop (with retry, not a single synchronous read of
	// Transport.HasCircuits() per frame). A direct read of
	// Transport.HasCircuits() is an INSTANTANEOUS snapshot of the Tor control
	// port: Tor closes generic circuits when idle, so it can report "no
	// circuit right now" while perfectly capable of building one for the
	// first real request.
	torOutMu sync.Mutex
	torOut   bool
	// hsUp is the H.S. indicator, m.hsUp in the desktop TUI: the hidden
	// service published and reachable as far as the network node can
	// tell (Transport.HSHealthy), kept by security.RunTorHealthLoop.
	hsUp bool
	// netRestarting: a Tor restart (security.RestartNetwork) is running.
	netRestarting bool

	// networkTick: single overridable callback for the periodic "recheck
	// Tor/hidden-service state" of the status bar on the "Network" page
	// (screens/network_log.go), same pattern as onConsole/onNetwork/onTorIn
	// above, not a listener list: every visit to the Network page registers a
	// new one that overwrites the previous, whose widget is no longer on
	// screen. The ticker that invokes it lives once for the whole session
	// (netboot.Start), never a new ticker per visit, which would leak a
	// goroutine.
	networkTickMu sync.Mutex
	onNetworkTick func()

	// contactOnline/contactSeenByPeer: PROCESS state (never persisted,
	// unlike keystore.Contact.LastSeenAt/LastAckAt, the "never/when" record
	// used for /cnt-info) behind the Contacts panel's dot1/dot2, equivalent of
	// model.contactStates (tui.go). contactOnline is rewritten in full on
	// every probe cycle (latest result, not a cumulative OR) rather than
	// derived from LastSeenAt.IsZero() (which, once true, never becomes
	// false again). Map keys are string(IdentityPub), NEVER username: two
	// contacts can share the same self-declared Username, never the same
	// IdentityPub.
	//
	// contactSeenByPeer is independent of contactOnline, not subordinate to
	// it, same design as desktop (see contactState.seenByPeer, tui.go):
	// absent=unknown, true=confirmed, false=no confirmation despite
	// repeated attempts (never a diagnosis: does not imply NAT/firewall on
	// their side: the same observation is indistinguishable from "they
	// removed us from their contact list" or "our ping never reaches its
	// destination"). true arrives through two independent paths: a
	// complete round-trip (their probe_ack) or direct proof (one of their
	// probe_ping messages received, even if OUR reply never
	// reaches them), and never decays on its own: contactSeenByPeerAt
	// records WHEN, for display. false is only reached after
	// contactOnlineStreak CONSECUTIVE online cycles with neither proof ever
	// arriving (never while offline: failing to reach them proves nothing
	// about the reverse direction), and once set, never resets on its own,
	// even when the contact goes offline.
	contactStateMu      sync.Mutex
	contactOnline       map[shared.HexKey]bool
	contactOnlineStreak map[shared.HexKey]int
	contactSeenByPeer   map[shared.HexKey]*bool
	contactSeenByPeerAt map[shared.HexKey]time.Time
	onContactsTick      func()
	onRestoreAsk        func()
	onProbeAsk          func()

	// LastValidDevices is how many valid devices the identity had at the
	// last probe cycle, 0 before the first (security.Once).
	LastValidDevices int

	// pageHelp: help text of the CURRENTLY shown page: /page-help must work
	// for every page, showing the help of the page it's launched from. Each
	// screen's Build* overwrites it with its own text as soon as it's built
	// (a string, not a callback: nothing needs to be invoked, only the latest
	// value read when the user taps "Help" in the "⋮" menu, always available
	// since generalMenuItems is shared by every page's menu). Known
	// limitation: on a screen reached via Nav.Push (not Nav.Replace) and then
	// left via "←", the sub-screen's text remains until another page is
	// visited: Pop does not rebuild or re-invoke anything on the screen
	// underneath.
	pageHelpMu sync.Mutex
	pageHelp   string

	// lockMu/interfaceLocked/lastActivityAt/lockTimeout/onLockChanged:
	// interface-lock-on-inactivity state, Android equivalent of
	// model.interfaceLocked/lastActivityAt/interfaceLockTimeout (tui.go,
	// internal/client/tui). The identity password always unlocks; the
	// optional PIN (+marker+duress position) lives in the shared keystore
	// (SetLockSecret/HasLockSecret/CheckLockSecret); only session
	// state (locked or not, last activity, current threshold) lives here.
	// onLockChanged (main.go) shows or hides the overlay
	// (Navigator.ShowLockOverlay/HideLockOverlay), NEVER called directly
	// from a background goroutine without going through
	// RunOnceStarted/fyne.Do, since it touches the canvas.
	lockMu          sync.Mutex
	interfaceLocked bool
	lastActivityAt  time.Time
	lockTimeout     time.Duration
	onLockChanged   func(locked bool)

	// lockedSinceAt/nukeTimeout: the "time" nuke trigger (Android port
	// of model.lockedSinceAt/timeNukeTimeout, tui.go): set whenever
	// interfaceLocked transitions false→true (Lock below), checked by
	// ShouldTimeNuke against nukeTimeout: how long the interface may
	// stay LOCKED, not how long it may stay INACTIVE before locking
	// (that's lockTimeout above). 0 = disabled.
	lockedSinceAt time.Time
	nukeTimeout   time.Duration
}

// WizardDraft holds the first-run wizard's answers until the keystore
// file is created (keystore.CreateFile).
type WizardDraft struct {
	// KS is the identity to store: a new one, or the one rebuilt from a
	// backup.
	KS *keystore.Keystore

	PasswordFile     string
	PasswordIdentity string
	DuressUsername   string
	DuressPassword   string
	NetPassword      string
	DeviceLabel      string
	// New: the identity was just created, not restored.
	New bool
	// ToConfirm: restored while another device of the identity is left,
	// so this device is to confirm on it; Joined: it entered the sibling
	// network with the backup's invitation.
	ToConfirm, Joined bool
}

// SetSession makes u the session's unlocked slot and u.Identity the
// session's identity.
func (s *State) SetSession(u *keystore.UnlockedSlot) {
	s.Session = u
	s.KS = u.Identity
}

// ClearSession drops the unlocked slot and its identity.
func (s *State) ClearSession() {
	s.Session = nil
	s.KS = nil
}

// LiveContacts returns a snapshot of the session identity's contacts
// without the emptied entries a deletion leaves in place
// (EmptyMirroredContact, EmptyPlainContact).
func (s *State) LiveContacts() []keystore.Contact {
	return s.KS.LiveContacts()
}

// ResetIdentityState drops everything held in memory on behalf of the
// identity the session ran with: Console lines, queued and pending
// invites, knocks waiting to be shown, contact reachability and room
// alerts. Called when the session switches identity.
func (s *State) ResetIdentityState() {
	s.consoleMu.Lock()
	s.consoleLines = nil
	s.bootHeaderDone = false
	s.consoleMu.Unlock()
	s.resetIdentityStateButConsole()
}

// SwapIdentityState is ResetIdentityState for a swap to the decoy
// identity with the app running: the Console stays, SwapConsole then
// keeps only what a swap keeps (client.SwapConsoleLine).
func (s *State) SwapIdentityState() {
	s.resetIdentityStateButConsole()
}

func (s *State) resetIdentityStateButConsole() {
	s.ClearReceivedFiles()
	s.knockMu.Lock()
	s.pendingKnocks = nil
	s.knockMu.Unlock()
	s.inviteMu.Lock()
	s.inviteQueue = nil
	s.inviteShowing = false
	s.inviteMu.Unlock()
	s.pendingInvitesMu.Lock()
	s.pendingInvites = nil
	s.pendingJoins = nil
	s.pendingInvitesMu.Unlock()
	s.contactStateMu.Lock()
	s.contactOnline = nil
	s.contactOnlineStreak = nil
	s.contactSeenByPeer = nil
	s.contactSeenByPeerAt = nil
	s.contactStateMu.Unlock()
	s.consoleAlertMu.Lock()
	s.consoleAlertOn = false
	s.consoleAlertMu.Unlock()
	s.roomAlertMu.Lock()
	s.roomAlertOn = nil
	s.roomAlertMu.Unlock()
}

// Connected reports whether an identity is currently published on a
// running network.
func (s *State) Connected() bool {
	return s.ServiceCtx != nil && s.ServiceCtx.Err() == nil
}

// SaveKS writes the session's own slot (keystore.UnlockedSlot.SaveSlot).
func (s *State) SaveKS() error {
	if s.Session == nil {
		return errNoSession
	}
	return s.Session.SaveSlot(s.KsPath)
}

var errNoSession = errors.New("no unlocked keystore session")

// SetPageHelp registers the current page's help text.
func (s *State) SetPageHelp(text string) {
	s.pageHelpMu.Lock()
	s.pageHelp = text
	s.pageHelpMu.Unlock()
}

// PageHelp returns the help text registered by the last page built (empty
// string if none has set it yet).
func (s *State) PageHelp() string {
	s.pageHelpMu.Lock()
	defer s.pageHelpMu.Unlock()
	return s.pageHelp
}

// SetContactOnline records the outcome of the latest probe cycle for a
// contact, called for EVERY probed contact, both success and failure.
// Also computes the streak of consecutive online cycles and, once it
// exceeds the threshold (Config.ProbeRetryCountOrDefault, the same knob
// reused from desktop for conceptual consistency) without
// contactSeenByPeer ever having been set, expires it to false, see the
// comment on the field.
func (s *State) SetContactOnline(pub []byte, online bool) {
	key := shared.KeyOf(pub)
	s.contactStateMu.Lock()
	if s.contactOnline == nil {
		s.contactOnline = make(map[shared.HexKey]bool)
	}
	if s.contactOnlineStreak == nil {
		s.contactOnlineStreak = make(map[shared.HexKey]int)
	}
	wasOnline := s.contactOnline[key]
	streak := 0
	if online {
		if wasOnline {
			streak = s.contactOnlineStreak[key] + 1
		} else {
			streak = 1
		}
	}
	s.contactOnline[key] = online
	s.contactOnlineStreak[key] = streak
	if online && s.contactSeenByPeer[key] == nil && streak >= s.Config.ProbeRetryCountOrDefault() {
		if s.contactSeenByPeer == nil {
			s.contactSeenByPeer = make(map[shared.HexKey]*bool)
		}
		no := false
		s.contactSeenByPeer[key] = &no
	}
	s.contactStateMu.Unlock()
}

// SetContactSeenByPeer records a "sees me" confirmation for the
// IdentityPub: true arrives either from a complete round-trip (their
// probe_ack, security.applyProbeAck) or from direct proof (one of their
// probe_ping messages received, security.probeAckIfMatch),
// both stronger than "online", independent of it. Never decays on its own:
// called only for the transition to true, never to reset to unknown.
func (s *State) SetContactSeenByPeer(pub []byte) {
	key := shared.KeyOf(pub)
	s.contactStateMu.Lock()
	if s.contactSeenByPeer == nil {
		s.contactSeenByPeer = make(map[shared.HexKey]*bool)
	}
	if s.contactSeenByPeerAt == nil {
		s.contactSeenByPeerAt = make(map[shared.HexKey]time.Time)
	}
	yes := true
	s.contactSeenByPeer[key] = &yes
	s.contactSeenByPeerAt[key] = time.Now()
	s.contactStateMu.Unlock()
}

// ContactStatus returns a contact's live status (by IdentityPub):
// online/knownOnline (tri-state: knownOnline=false → never probed in this
// process, grey dot) and seenByPeer (nil=unknown, true=confirmed,
// false=no confirmation despite repeated attempts, independent of
// online, see the comment on the field), plus seenByPeerAt (valid only if
// seenByPeer!=nil && *seenByPeer).
func (s *State) ContactStatus(pub []byte) (online, knownOnline bool, seenByPeer *bool, seenByPeerAt time.Time) {
	key := shared.KeyOf(pub)
	s.contactStateMu.Lock()
	defer s.contactStateMu.Unlock()
	online, knownOnline = s.contactOnline[key]
	seenByPeer = s.contactSeenByPeer[key]
	seenByPeerAt = s.contactSeenByPeerAt[key]
	return
}

// SetOnProbeAsk registers the callback that opens the questions due at
// the end of a probe cycle (a lower threshold, the removal of this
// device, a device to confirm again, a refusal), run by FireProbeAsk.
func (s *State) SetOnProbeAsk(cb func()) {
	s.contactStateMu.Lock()
	s.onProbeAsk = cb
	s.contactStateMu.Unlock()
}

// FireProbeAsk runs the callback of SetOnProbeAsk.
func (s *State) FireProbeAsk() {
	s.contactStateMu.Lock()
	cb := s.onProbeAsk
	s.contactStateMu.Unlock()
	if cb != nil {
		cb()
	}
}

// SetOnRestoreAsk registers the callback that opens the questions on the
// state of the identity's devices after a restore with no other device
// left, run by FireRestoreAsk once they are due.
func (s *State) SetOnRestoreAsk(cb func()) {
	s.contactStateMu.Lock()
	s.onRestoreAsk = cb
	s.contactStateMu.Unlock()
}

// FireRestoreAsk runs the callback of SetOnRestoreAsk when the questions
// are due (Keystore.RestoreAskReady), at the end of every probe cycle.
func (s *State) FireRestoreAsk() {
	ks := s.KS
	if ks == nil || !ks.RestoreAskReady() {
		return
	}
	s.contactStateMu.Lock()
	cb := s.onRestoreAsk
	s.contactStateMu.Unlock()
	if cb != nil {
		cb()
	}
}

// SetOnContactsTick registers the callback to invoke when contacts' live
// status changes (end of a probe cycle, or an ack received out of cycle): nil
// to disable it, when the Contacts panel is off screen. Same
// overridable-single-callback pattern as onTorIn above.
func (s *State) SetOnContactsTick(cb func()) {
	s.contactStateMu.Lock()
	s.onContactsTick = cb
	s.contactStateMu.Unlock()
}

// FireContactsTick invokes the current callback, if present.
func (s *State) FireContactsTick() {
	s.contactStateMu.Lock()
	cb := s.onContactsTick
	s.contactStateMu.Unlock()
	if cb != nil {
		cb()
	}
}

// SetOnNetworkTick registers the callback for the periodic status-bar
// refresh in "Network" (nil to disable it, when the screen closes).
func (s *State) SetOnNetworkTick(cb func()) {
	s.networkTickMu.Lock()
	s.onNetworkTick = cb
	s.networkTickMu.Unlock()
}

// FireNetworkTick invokes the current callback, if present, called by the
// single ticker started in netboot.Start.
func (s *State) FireNetworkTick() {
	s.networkTickMu.Lock()
	cb := s.onNetworkTick
	s.networkTickMu.Unlock()
	if cb != nil {
		cb()
	}
}

// MarkAppStarted signals that Fyne's mobile driver has really started its
// main loop (called by main.go inside a.Lifecycle().SetOnStarted, BEFORE
// w.ShowAndRun()), from that point on fyne.Do() queues correctly instead
// of running immediately and synchronously (see the comment on the fields
// above). Drains and runs every callback accumulated by RunOnceStarted
// while the app hadn't started yet.
func (s *State) MarkAppStarted() {
	s.appStartedMu.Lock()
	s.appStarted = true
	pending := s.pendingStart
	s.pendingStart = nil
	s.appStartedMu.Unlock()
	for _, fn := range pending {
		fyne.Do(fn)
	}
}

// RunOnceStarted runs fn through fyne.Do as soon as the main loop has
// really started, if it already has, queues it immediately (a direct
// fyne.Do); otherwise queues it for MarkAppStarted. For anyone who needs
// to touch the canvas (e.g. Canvas().Focus(), to open the keyboard) from
// the very first screen built by main.go before w.ShowAndRun(), see
// screens.BuildUnlock.
func (s *State) RunOnceStarted(fn func()) {
	s.appStartedMu.Lock()
	started := s.appStarted
	if !started {
		s.pendingStart = append(s.pendingStart, fn)
	}
	s.appStartedMu.Unlock()
	if started {
		fyne.Do(fn)
	}
}

// RegisterRoom registers a real room just connected (screens.ConnectRoom)
// in the registry consulted by /quit, see the comment on the openRooms
// field.
func (s *State) RegisterRoom(r *chat.RoomState) {
	s.openRoomsMu.Lock()
	if s.openRooms == nil {
		s.openRooms = make(map[string]*chat.RoomState)
	}
	s.openRooms[r.GroupID] = r
	s.openRoomsMu.Unlock()
}

// UnregisterRoom removes a room from the registry, called by
// screens.confirmLeaveRoom (/grp-exit) right after closing the connection,
// so /quit doesn't try to close it a second time.
func (s *State) UnregisterRoom(groupID string) {
	s.openRoomsMu.Lock()
	delete(s.openRooms, groupID)
	s.openRoomsMu.Unlock()
	if s.KS != nil {
		s.KS.ForgetRoom(groupID)
	}
}

// RoomByGroupID looks up an open room by GroupID, used by
// security.applyInviteDeclined to route an incoming decline to the right
// host tab.
func (s *State) RoomByGroupID(groupID string) *chat.RoomState {
	s.openRoomsMu.Lock()
	defer s.openRoomsMu.Unlock()
	return s.openRooms[groupID]
}

// OpenRooms returns a copy of all real rooms currently registered, used
// only by /quit to close all of them before cancelling State.Ctx.
func (s *State) OpenRooms() []*chat.RoomState {
	s.openRoomsMu.Lock()
	defer s.openRoomsMu.Unlock()
	out := make([]*chat.RoomState, 0, len(s.openRooms))
	for _, r := range s.openRooms {
		out = append(out, r)
	}
	return out
}

// ClearOpenRooms empties the registry, called by /quit after closing every
// connection, so a new unlock in the same process starts from an empty
// registry instead of dragging along dead entries.
func (s *State) ClearOpenRooms() {
	s.openRoomsMu.Lock()
	for id := range s.openRooms {
		if s.KS != nil {
			s.KS.ForgetRoom(id)
		}
	}
	s.openRooms = nil
	s.joiningRooms = nil
	s.openRoomsMu.Unlock()
}

// SetJoining marks the first connection to room groupID as in progress
// (on) or ended (off), see screens.ConnectRoom.
func (s *State) SetJoining(groupID string, on bool) {
	s.openRoomsMu.Lock()
	defer s.openRoomsMu.Unlock()
	if !on {
		delete(s.joiningRooms, groupID)
		return
	}
	if s.joiningRooms == nil {
		s.joiningRooms = make(map[string]bool)
	}
	s.joiningRooms[groupID] = true
}

// RoomOpenOrJoining reports whether room groupID is open or its first
// connection is in progress.
func (s *State) RoomOpenOrJoining(groupID string) bool {
	s.openRoomsMu.Lock()
	defer s.openRoomsMu.Unlock()
	return s.openRooms[groupID] != nil || s.joiningRooms[groupID]
}

// SetTorIn marks inbound connectivity as confirmed, at every inbound
// knock (TorInAt), and notifies the registered callback, if any (the
// Network screen, if open), on the false→true transition.
func (s *State) SetTorIn() {
	s.torInMu.Lock()
	s.torInAt = time.Now()
	if s.torIn {
		s.torInMu.Unlock()
		return
	}
	s.torIn = true
	cb := s.onTorIn
	s.torInMu.Unlock()
	if cb != nil {
		cb()
	}
}

// TorIn reports whether a self-probe has already confirmed inbound
// reachability.
func (s *State) TorIn() bool {
	s.torInMu.Lock()
	defer s.torInMu.Unlock()
	return s.torIn
}

// TorInAt is the arrival of the latest inbound knock.
func (s *State) TorInAt() time.Time {
	s.torInMu.Lock()
	defer s.torInMu.Unlock()
	return s.torInAt
}

// ResetTorIn clears the inbound confirmation when Tor circuits are lost,
// equivalent of desktop's "circuits lost: reset inbound too" (tui.go: case
// torProbeResultMsg), called by security.RunTorHealthLoop. Unlike SetTorIn
// (which notifies the callback only on the false→true transition), this
// also notifies true→false: the UI must be able to show that the
// confirmation has expired, not only when it arrives.
func (s *State) ResetTorIn() {
	s.torInMu.Lock()
	if !s.torIn {
		s.torInMu.Unlock()
		return
	}
	s.torIn = false
	cb := s.onTorIn
	s.torInMu.Unlock()
	if cb != nil {
		cb()
	}
}

// SetOnTorIn registers the callback invoked on the first inbound confirmation
// (nil to disable it, when the Network screen closes).
func (s *State) SetOnTorIn(cb func()) {
	s.torInMu.Lock()
	s.onTorIn = cb
	s.torInMu.Unlock()
}

// SetTorOut/TorOut: "Tor circuits available" state maintained in the
// background (see the comment on the torOut field), no dedicated
// callback, the periodic UI refresh already goes through FireNetworkTick
// (called by security.RunTorHealthLoop after every check) and the
// standalone poll in screens/shell.go.
func (s *State) SetTorOut(up bool) {
	s.torOutMu.Lock()
	s.torOut = up
	s.torOutMu.Unlock()
}

func (s *State) TorOut() bool {
	s.torOutMu.Lock()
	defer s.torOutMu.Unlock()
	return s.torOut
}

// SetHSUp/HSUp: the H.S. indicator (see the hsUp field).
func (s *State) SetHSUp(up bool) {
	s.torOutMu.Lock()
	s.hsUp = up
	s.torOutMu.Unlock()
}

func (s *State) HSUp() bool {
	s.torOutMu.Lock()
	defer s.torOutMu.Unlock()
	return s.hsUp
}

// BeginNetRestart marks a Tor restart as running; false if one already
// is. EndNetRestart clears the mark.
func (s *State) BeginNetRestart() bool {
	s.torOutMu.Lock()
	defer s.torOutMu.Unlock()
	if s.netRestarting {
		return false
	}
	s.netRestarting = true
	return true
}

func (s *State) EndNetRestart() {
	s.torOutMu.Lock()
	s.netRestarting = false
	s.torOutMu.Unlock()
}

// consoleEntry is one Console line with what a swap to the decoy
// identity does with it (client.ConsoleKind); addr is the address the
// line shows, client.ConsoleOwnAddress only.
type consoleEntry struct {
	text string
	kind client.ConsoleKind
	addr string
	tone ConsoleTone
}

// ConsoleTone is the color of a Console line, as the styles of the
// desktop Console: ToneError red (styleErr: errors, contacts not
// reachable), ToneOK green (styleOwnMsg: contacts online), ToneNormal the
// text color.
type ConsoleTone int

const (
	ToneNormal ConsoleTone = iota
	ToneError
	ToneOK
)

// ConsoleLine is one Console line with its color.
type ConsoleLine struct {
	Text string
	Tone ConsoleTone
}

// AppendConsole appends an already-formatted line to the Console log, for
// startup lines (network/hidden-service bootstrap), which on desktop never
// carry a separate timestamp or bullet (tui.go:
// chatLine{isSystem:true,plain:true} → rendered as plain text) and instead
// embed their own time in the text via elapsed() (cmd/main.go): replicated
// here with the SAME i18n keys "cli.*", not a rewritten equivalent. The
// line counts as tied to the identity (client.ConsoleIdentity).
func (s *State) AppendConsole(line string) {
	s.appendConsoleEntry(consoleEntry{text: line})
}

// AppendConsoleNeutral is AppendConsole for a line any identity could
// have produced (client.ConsoleNeutral): kept at a swap.
func (s *State) AppendConsoleNeutral(line string) {
	s.appendConsoleEntry(consoleEntry{text: line, kind: client.ConsoleNeutral})
}

// AppendConsoleOwnAddress is AppendConsole for the line announcing the
// address addr the session listens on (client.ConsoleOwnAddress):
// rewritten with the new address at a swap.
func (s *State) AppendConsoleOwnAddress(line, addr string) {
	s.appendConsoleEntry(consoleEntry{text: line, kind: client.ConsoleOwnAddress, addr: addr})
}

// SwapConsole applies a swap to the decoy identity listening on newAddr
// to the Console: only the lines client.SwapConsoleLine keeps stay,
// own-address lines rewritten with newAddr.
func (s *State) SwapConsole(newAddr string) {
	s.consoleMu.Lock()
	out := make([]consoleEntry, 0, len(s.consoleLines))
	for _, e := range s.consoleLines {
		text, ok := client.SwapConsoleLine(e.kind, e.text, e.addr, newAddr)
		if !ok {
			continue
		}
		e.text = text
		if e.kind == client.ConsoleOwnAddress {
			e.addr = newAddr
		}
		out = append(out, e)
	}
	s.consoleLines = out
	cb := s.onConsole
	s.consoleMu.Unlock()
	if cb != nil {
		cb()
	}
}

// AppendConsoleEvent appends an event line (errors, periodic probe...) with
// a timestamp, equivalent to localDisplayMsg on desktop (tui.go, a
// chatLine with Timestamp set → "HH:MM • text"). For an actual ERROR (not
// an informational event like the periodic probe) use AppendConsoleError,
// which additionally lights up the indicator; this method alone never
// touches it.
func (s *State) AppendConsoleEvent(line string) {
	s.appendConsoleEntry(consoleEntry{text: shared.Now() + " • " + line})
}

// AppendConsoleEventTone is AppendConsoleEvent with a color (ConsoleTone),
// never touching the indicator: e.g. the contacts online and not
// reachable at the end of a probe, a routine state, not an error.
func (s *State) AppendConsoleEventTone(line string, tone ConsoleTone) {
	s.appendConsoleEntry(consoleEntry{text: shared.Now() + " • " + line, tone: tone})
}

// AppendConsoleEventNeutral is AppendConsoleEvent for an event any
// identity could have produced (client.ConsoleNeutral): kept at a swap.
func (s *State) AppendConsoleEventNeutral(line string) {
	s.appendConsoleEntry(consoleEntry{text: shared.Now() + " • " + line, kind: client.ConsoleNeutral})
}

// AppendConsoleError is like AppendConsoleEvent, but for an actual error
// (screens.ShowCopyableError, its only caller): lights up the Console
// button's red indicator if the user isn't already looking at it right
// now, equivalent of "m.tabs[idx].hasError = true" in tui.go.
func (s *State) AppendConsoleError(line string) {
	s.appendConsoleEntry(consoleEntry{text: shared.Now() + " • " + line, tone: ToneError})
	if s.ActiveTab() != "console" {
		s.SetConsoleAlert(true)
	}
}

// AppendConsoleErrorNeutral is AppendConsoleError for an error any
// identity could have produced (client.ConsoleNeutral): kept at a swap.
func (s *State) AppendConsoleErrorNeutral(line string) {
	s.appendConsoleEntry(consoleEntry{text: shared.Now() + " • " + line, kind: client.ConsoleNeutral, tone: ToneError})
	if s.ActiveTab() != "console" {
		s.SetConsoleAlert(true)
	}
}

// DebugOn reports whether debug mode (equivalent of /pgm-debug on|off) is
// currently active.
func (s *State) DebugOn() bool {
	s.debugMu.Lock()
	defer s.debugMu.Unlock()
	return s.debugOn
}

// SetDebugEnabled enables/disables client.dbg() at the process level, see
// the comment on the debugOn field for why this state lives here rather
// than as a local variable of screens.BuildConsole. No-op if the requested
// state already matches the current one (avoids starting a second reader
// goroutine if the button is pressed twice in a row, or closing the same
// channel twice).
func (s *State) SetDebugEnabled(on bool) {
	s.debugMu.Lock()
	if on == s.debugOn {
		s.debugMu.Unlock()
		return
	}
	s.debugOn = on
	if on {
		ch := make(chan string, 500)
		s.debugCh = ch
		s.debugMu.Unlock()
		client.SetDebug(ch)
		go func() {
			for line := range ch {
				s.AppendConsoleEvent("[dbg] " + line)
			}
		}()
		return
	}
	ch := s.debugCh
	s.debugCh = nil
	s.debugMu.Unlock()
	client.SetDebug(nil)
	if ch != nil {
		close(ch)
	}
}

// CompactOn reports whether Console log compaction (equivalent of /pgm-compact
// on|off) is currently active.
func (s *State) CompactOn() bool {
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	return s.compactOn
}

// SetCompactEnabled enables/disables compaction, see the comment on the
// compactOn field for why this state lives here.
func (s *State) SetCompactEnabled(on bool) {
	s.compactMu.Lock()
	s.compactOn = on
	s.compactMu.Unlock()
}

// SetConsoleMaxLines sets how many lines the Console keeps
// (console_max_lines), the oldest dropped first; applied at the next
// line.
func (s *State) SetConsoleMaxLines(n int) {
	s.consoleMu.Lock()
	s.consoleMax = n
	s.consoleMu.Unlock()
}

func (s *State) appendConsoleEntry(e consoleEntry) {
	s.consoleMu.Lock()
	s.consoleLines = append(s.consoleLines, e)
	limit := s.consoleMax
	if limit <= 0 {
		limit = config.Default().ConsoleMaxLines
	}
	if n := len(s.consoleLines) - limit; n > 0 {
		clear(s.consoleLines[:n])
		s.consoleLines = s.consoleLines[n:]
	}
	cb := s.onConsole
	s.consoleMu.Unlock()
	if cb != nil {
		cb()
	}
}

// SetActiveTab/ActiveTab track which shell button is shown RIGHT NOW, see
// the comment on the activeTab field.
func (s *State) SetActiveTab(tab string) {
	s.activeTabMu.Lock()
	s.activeTab = tab
	s.activeTabMu.Unlock()
}

func (s *State) ActiveTab() string {
	s.activeTabMu.Lock()
	defer s.activeTabMu.Unlock()
	return s.activeTab
}

// TryStartProbing marks the start of a probe cycle if none is already
// running: returns false (without touching state) if one was already
// running, so the caller can decide whether to skip silently (the
// periodic ticker) or warn the user (a manual trigger). Must always be
// paired with a later StopProbing, typically in a defer or at the end of
// the goroutine.
func (s *State) TryStartProbing() bool {
	s.probingMu.Lock()
	defer s.probingMu.Unlock()
	if s.probing {
		return false
	}
	s.probing = true
	return true
}

// StopProbing closes the cycle started by the last successful
// TryStartProbing.
func (s *State) StopProbing() {
	s.probingMu.Lock()
	s.probing = false
	s.probingMu.Unlock()
}

// NewListenerSilence creates and registers as "current" the silencing flag
// for a listener just started (netboot.Start, first boot): must be called
// once at startup, before any rotation.
func (s *State) NewListenerSilence() *atomic.Bool {
	s.listenerSilenceMu.Lock()
	defer s.listenerSilenceMu.Unlock()
	s.currentListenerSilence = new(atomic.Bool)
	return s.currentListenerSilence
}

// SetOnNavigateTab registers the callback that updates the shell's fixed
// button highlighting, called once by BuildShell (nil elsewhere, never
// overridden at runtime).
func (s *State) SetOnNavigateTab(cb func(tab string)) {
	s.navigateTabMu.Lock()
	s.navigateTabCB = cb
	s.navigateTabMu.Unlock()
}

// NavigateTab must be called by any page that navigates PROGRAMMATICALLY
// (Nav.Replace/Push, not a tap on the corresponding shell button) to one
// of the fixed tabs' pages (console/network/contacts/groups/files): keeps
// the shell's highlighting consistent with the page actually visible. Fine
// to call it for pages PUSHED on top too (e.g. a single contact's detail
// reached from a choice popup): conceptually they remain "inside" that tab
// even when not the exact list page.
func (s *State) NavigateTab(tab string) {
	s.navigateTabMu.Lock()
	cb := s.navigateTabCB
	s.navigateTabMu.Unlock()
	if cb != nil {
		cb(tab)
	}
}

// SetConsoleAlert/ConsoleAlert: the Console button's "unseen error"
// indicator, see the comment on the consoleAlertOn field.
func (s *State) SetConsoleAlert(v bool) {
	s.consoleAlertMu.Lock()
	s.consoleAlertOn = v
	s.consoleAlertMu.Unlock()
}

func (s *State) ConsoleAlert() bool {
	s.consoleAlertMu.Lock()
	defer s.consoleAlertMu.Unlock()
	return s.consoleAlertOn
}

// SetRoomAlert/RoomAlert: a real room's (groupID) "unread message"
// indicator, see the comment on the roomAlertOn field.
func (s *State) SetRoomAlert(groupID string, v bool) {
	s.roomAlertMu.Lock()
	if s.roomAlertOn == nil {
		s.roomAlertOn = make(map[string]bool)
	}
	s.roomAlertOn[groupID] = v
	s.roomAlertMu.Unlock()
}

func (s *State) RoomAlert(groupID string) bool {
	s.roomAlertMu.Lock()
	defer s.roomAlertMu.Unlock()
	return s.roomAlertOn[groupID]
}

// DeleteRoomAlert removes a room's entry entirely (screens.RemoveRoomTab,
// /grp-exit), unlike SetRoomAlert(groupID, false), leaves no dead entry
// in the map for a GroupID that will never return (a new invite always
// generates a new GroupID, never reused).
func (s *State) DeleteRoomAlert(groupID string) {
	s.roomAlertMu.Lock()
	delete(s.roomAlertOn, groupID)
	s.roomAlertMu.Unlock()
}

// ConsoleLines returns a copy of all lines accumulated so far.
func (s *State) ConsoleLines() []string {
	s.consoleMu.Lock()
	defer s.consoleMu.Unlock()
	out := make([]string, len(s.consoleLines))
	for i, e := range s.consoleLines {
		out[i] = e.text
	}
	return out
}

// ConsoleStyledLines is ConsoleLines with each line's color.
func (s *State) ConsoleStyledLines() []ConsoleLine {
	s.consoleMu.Lock()
	defer s.consoleMu.Unlock()
	out := make([]ConsoleLine, len(s.consoleLines))
	for i, e := range s.consoleLines {
		out[i] = ConsoleLine{Text: e.text, Tone: e.tone}
	}
	return out
}

// SetOnConsole registers the callback invoked on every new line (nil to
// disable it, when the Console screen closes).
func (s *State) SetOnConsole(cb func()) {
	s.consoleMu.Lock()
	s.onConsole = cb
	s.consoleMu.Unlock()
}

// maxNetworkLogLines caps networkLines' growth: much lower than the
// Console's cap (console_max_lines): unlike Console (sporadic events), the
// network log is Tor/I2P's entire raw stdout: dozens of lines per second
// during an active I2P bootstrap. Only the most recent lines matter for
// live diagnostics; no need to keep hundreds.
const maxNetworkLogLines = 50

// AppendNetworkLog appends a line to the network (Tor/I2P) log and notifies
// the registered callback, if any (the Network screen, if currently open). No
// timestamp is prepended here: Tor's raw lines already embed their own
// date/time (e.g. "Jul 27 18:32:42.370 [notice]"), so an HH:MM:SS prefix
// would be redundant.
//
// An active i2pd bootstrap/NetDb exploration produces dozens of lines per
// second. Two limits keep it from stalling the whole app (changing page,
// tapping buttons), since every fyne.Do is a scheduling request on Fyne's
// SINGLE UI thread, the same one that processes taps and page changes:
//  1. the accumulated lines are capped (maxNetworkLogLines above);
//  2. networkRefreshPending (see the comment on the field) keeps at most ONE
//     fyne.Do pending, however many lines arrive, also with the app in the
//     background, where the "Network page is the active one" gate
//     (st.ActiveTab() == "network") alone stays true.
//
// Same gating principle as desktop (tui.go: torLogMsg repaginates the
// viewport ONLY if m.active == m.torTabIdx); the coalescing has no desktop
// equivalent: bubbletea only re-reads state when its own Update() loop runs.
func (s *State) AppendNetworkLog(line string) {
	s.networkMu.Lock()
	s.networkLines = append(s.networkLines, line)
	if len(s.networkLines) > maxNetworkLogLines {
		s.networkLines = s.networkLines[len(s.networkLines)-maxNetworkLogLines:]
	}
	cb := s.onNetwork
	shouldNotify := cb != nil && !s.networkRefreshPending && s.ActiveTab() == "network"
	if shouldNotify {
		s.networkRefreshPending = true
	}
	s.networkMu.Unlock()
	if shouldNotify {
		cb()
	}
}

// NetworkRefreshStarting clears the coalescing flag: must be called by
// the Network screen as the very first thing inside the actual refresh
// (already on the UI thread, after being scheduled via fyne.Do): an
// AppendNetworkLog arriving from this point on schedules a new fyne.Do,
// keeping content up to date without ever accumulating more than one
// queued refresh at a time. See the comment on the networkRefreshPending
// field.
func (s *State) NetworkRefreshStarting() {
	s.networkMu.Lock()
	s.networkRefreshPending = false
	s.networkMu.Unlock()
}

// NetworkLogLines returns a copy of all lines accumulated so far.
func (s *State) NetworkLogLines() []string {
	s.networkMu.Lock()
	defer s.networkMu.Unlock()
	out := make([]string, len(s.networkLines))
	copy(out, s.networkLines)
	return out
}

// SetOnNetworkLog registers the callback invoked on every new line (nil to
// disable it, when the Network screen closes).
func (s *State) SetOnNetworkLog(cb func()) {
	s.networkMu.Lock()
	s.onNetwork = cb
	s.networkMu.Unlock()
}

// PendingInvite, equivalent of tui.go:pendingInvite. Label is descriptive
// text (never executed), used only for the Console queue/expiry message;
// Retry repeats exactly the same original invite/arguments once every
// contact in Pending is confirmed.
type PendingInvite struct {
	Label string
	// Pending maps the member key of every contact not yet ready to its
	// display name.
	Pending  map[shared.HexKey]string
	Retry    func()
	Deadline time.Time
}

// PendingJoin is an invite RECEIVED and accepted while no valid device of
// its host was known yet, the counterpart of PendingInvite for the
// opposite direction (tui.go: pendingJoin): Join runs as soon as the host
// has a valid device, or it expires at Deadline.
type PendingJoin struct {
	HostPub  []byte
	HostName string
	GroupID  string
	Join     func()
	Deadline time.Time
}

// QueuePendingJoin queues an accepted invite whose host has no valid
// device yet, equivalent of tui.go:queuePendingJoin: a resent invite to
// the same room replaces the queued one, the wait is announced in the
// Console and a probe round starts at once, never a blind wait.
func (s *State) QueuePendingJoin(pj *PendingJoin) {
	pj.Deadline = time.Now().Add(s.Config.InviteQueueTimeoutDuration())
	s.pendingInvitesMu.Lock()
	s.pendingJoins = slices.DeleteFunc(s.pendingJoins, func(q *PendingJoin) bool {
		return pj.GroupID != "" && q.GroupID == pj.GroupID
	})
	s.pendingJoins = append(s.pendingJoins, pj)
	s.pendingInvitesMu.Unlock()
	s.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.err_contact_no_valid_device"), pj.HostName))
	if s.probeNow == nil || !s.TryStartProbing() {
		return
	}
	go func() {
		defer s.StopProbing()
		s.probeNow()
	}()
}

// QueuePendingInvite queues an invite toward one or more contacts with no
// valid device known yet, equivalent of tui.go:queuePendingInvite: never
// a hard error, a probe round starts IMMEDIATELY and the actual invite
// runs on its own as soon as RetryPendingInvites finds it fully ready.
func (s *State) QueuePendingInvite(label string, pendingPubs [][]byte, retry func()) {
	pending := make(map[shared.HexKey]string, len(pendingPubs))
	names := make([]string, 0, len(pendingPubs))
	for _, pub := range pendingPubs {
		name := string(client.MemberKeyOf(pub))
		if c, ok := s.KS.GetContactByPub(pub); ok {
			name = c.DisplayName()
		}
		pending[client.MemberKeyOf(pub)] = name
		names = append(names, name)
	}
	s.pendingInvitesMu.Lock()
	s.pendingInvites = append(s.pendingInvites, &PendingInvite{
		Label:    label,
		Pending:  pending,
		Retry:    retry,
		Deadline: time.Now().Add(s.Config.InviteQueueTimeoutDuration()),
	})
	s.pendingInvitesMu.Unlock()
	s.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.invite_queue_pending"), label, strings.Join(names, ", ")))
	if s.probeNow == nil || !s.TryStartProbing() {
		return
	}
	go func() {
		defer s.StopProbing()
		s.probeNow()
	}()
}

// SetProbeNow registers the closure that triggers an immediate probe
// cycle: populated by netboot.Start with func() { security.Once(s.Ctx, s)
// } (same scheme as PublishRootHiddenService: security cannot import
// netboot: import cycle, while netboot already imports security). Used
// by QueuePendingInvite to probe a not-yet-ready contact immediately,
// instead of waiting up to a minute for
// RunProbeLoop's next periodic cycle.
func (s *State) SetProbeNow(fn func()) {
	s.probeNow = fn
}

// RetryQueued retries every queued invite whose contacts now have a
// valid device, equivalent of tui.go:retryQueued: called at the end of a
// probe cycle and whenever a contact's graph may have changed
// (probe_ack, graph_news).
func (s *State) RetryQueued() {
	s.pendingInvitesMu.Lock()
	seen := make(map[shared.HexKey]bool)
	var pubs [][]byte
	for _, pi := range s.pendingInvites {
		for k := range pi.Pending {
			if !seen[k] {
				seen[k] = true
				pubs = append(pubs, k.Bytes())
			}
		}
	}
	for _, pj := range s.pendingJoins {
		if k := client.MemberKeyOf(pj.HostPub); !seen[k] {
			seen[k] = true
			pubs = append(pubs, pj.HostPub)
		}
	}
	s.pendingInvitesMu.Unlock()
	for _, pub := range pubs {
		s.RetryPendingInvites(pub)
	}
}

// RetryPendingInvites checks whether the contact with identity key pub
// now has a valid device and, for every queued invite waiting on it,
// removes it from its own Pending set: an invite whose set becomes empty
// is run immediately (Retry) and removed from the queue, equivalent of
// tui.go:retryPendingInvites.
func (s *State) RetryPendingInvites(pub []byte) {
	ks := s.KS
	if ks == nil {
		return
	}
	if _, ok := ks.GetContactByPub(pub); !ok || len(ks.ContactAddresses(pub)) == 0 {
		return
	}
	s.pendingInvitesMu.Lock()
	var toRun []func()
	remaining := s.pendingInvites[:0]
	for _, pi := range s.pendingInvites {
		delete(pi.Pending, client.MemberKeyOf(pub))
		if len(pi.Pending) == 0 {
			toRun = append(toRun, pi.Retry)
			continue
		}
		remaining = append(remaining, pi)
	}
	s.pendingInvites = remaining
	joins := s.pendingJoins[:0]
	for _, pj := range s.pendingJoins {
		if bytes.Equal(pj.HostPub, pub) {
			toRun = append(toRun, pj.Join)
			continue
		}
		joins = append(joins, pj)
	}
	s.pendingJoins = joins
	s.pendingInvitesMu.Unlock()
	for _, retry := range toRun {
		retry()
	}
}

// SweepExpiredPendingInvites discards every queued invite whose deadline
// has already passed, never a retry, only a Console warning, equivalent of
// desktop's sweep (case probeResultMsg, tui.go). Called by security.Once
// at the end of every periodic probe cycle, not by a dedicated ticker.
func (s *State) SweepExpiredPendingInvites() {
	s.pendingInvitesMu.Lock()
	now := time.Now()
	var expired []*PendingInvite
	remaining := s.pendingInvites[:0]
	for _, pi := range s.pendingInvites {
		if now.After(pi.Deadline) {
			expired = append(expired, pi)
			continue
		}
		remaining = append(remaining, pi)
	}
	s.pendingInvites = remaining
	var expiredJoins []*PendingJoin
	joins := s.pendingJoins[:0]
	for _, pj := range s.pendingJoins {
		if now.After(pj.Deadline) {
			expiredJoins = append(expiredJoins, pj)
			continue
		}
		joins = append(joins, pj)
	}
	s.pendingJoins = joins
	s.pendingInvitesMu.Unlock()
	for _, pj := range expiredJoins {
		s.AppendConsoleError(fmt.Sprintf(i18n.T("tui.join_queue_timeout"), pj.HostName))
	}
	for _, pi := range expired {
		still := make([]string, 0, len(pi.Pending))
		for _, name := range pi.Pending {
			still = append(still, name)
		}
		s.AppendConsoleError(fmt.Sprintf(i18n.T("tui.invite_queue_timeout"), pi.Label, strings.Join(still, ", ")))
	}
}

// AddressFromPub returns the address of identity pub: this device's own
// for the open identity, the first valid device of a contact otherwise
// (keystore.Keystore.ContactAddress), empty when none is known.
func (s *State) AddressFromPub(pub ed25519.PublicKey) string {
	if s.KS == nil {
		return ""
	}
	if bytes.Equal(pub, s.KS.IdentityPubKey()) {
		return s.KS.OwnAddress()
	}
	return s.KS.ContactAddress(pub)
}

// DerivedAddressFromPub returns the address of a service whose encryption
// key derives from its signing key pub (the devices section's device
// service).
func (s *State) DerivedAddressFromPub(pub ed25519.PublicKey) string {
	return transport.DerivedAddressOf(s.NetKind(), pub)
}

// NetKind returns the network the app runs on.
func (s *State) NetKind() transport.Kind {
	if s.NetworkName == "I2P" {
		return transport.KindI2P
	}
	return transport.KindTor
}

// AddPendingKnock queues a received invite and notifies the registered
// callback, if any (the "room" screen, if open at that moment).
func (s *State) AddPendingKnock(k shared.KnockPayload) {
	// The host resends an invite until the invitee is online in the
	// room: a copy arriving while that room is open or joining is not a
	// new invite. Accepting it would open a second connection of the
	// same member, and the two would replace each other in the room
	// forever.
	if s.RoomOpenOrJoining(k.GroupID) {
		return
	}
	s.knockMu.Lock()
	// A more recent invite to the same room replaces the queued one.
	s.pendingKnocks = slices.DeleteFunc(s.pendingKnocks, func(pk shared.KnockPayload) bool {
		return pk.GroupID == k.GroupID
	})
	s.pendingKnocks = append(s.pendingKnocks, k)
	cb := s.onKnock
	s.knockMu.Unlock()
	if cb != nil {
		cb()
	}
}

// TakePendingKnocks returns and empties the invites queued so far.
func (s *State) TakePendingKnocks() []shared.KnockPayload {
	s.knockMu.Lock()
	defer s.knockMu.Unlock()
	out := s.pendingKnocks
	s.pendingKnocks = nil
	return out
}

// SetOnKnock registers the callback invoked on every new invite (nil to
// disable it, e.g. when the screen that set it closes).
func (s *State) SetOnKnock(cb func()) {
	s.knockMu.Lock()
	s.onKnock = cb
	s.knockMu.Unlock()
}

// EnqueueInvites queues invites just taken from TakePendingKnocks, see the
// comment on the inviteQueue field above for why it lives here rather than
// as a local variable of shell.go.
func (s *State) EnqueueInvites(knocks []shared.KnockPayload) {
	if len(knocks) == 0 {
		return
	}
	s.inviteMu.Lock()
	for _, k := range knocks {
		// A more recent invite to the same room replaces the queued one.
		s.inviteQueue = slices.DeleteFunc(s.inviteQueue, func(q shared.KnockPayload) bool {
			return q.GroupID == k.GroupID
		})
		s.inviteQueue = append(s.inviteQueue, k)
	}
	s.inviteMu.Unlock()
}

// NextInvite pops the first queued invite to show it as an automatic popup
// (shell.go): ok is false if a popup is already open (inviteShowing) or
// the queue is empty; self-healing: no action needed in that case, the
// caller retries on the next invite/close. The caller MUST call
// InviteDialogClosed once the user decides.
func (s *State) NextInvite() (shared.KnockPayload, bool) {
	s.inviteMu.Lock()
	defer s.inviteMu.Unlock()
	for !s.inviteShowing && len(s.inviteQueue) > 0 {
		k := s.inviteQueue[0]
		s.inviteQueue = s.inviteQueue[1:]
		// Queued before the same room was accepted from another copy.
		if s.RoomOpenOrJoining(k.GroupID) {
			continue
		}
		s.inviteShowing = true
		return k, true
	}
	return shared.KnockPayload{}, false
}

// InviteDialogClosed signals that the current popup has been decided
// (accepted or rejected): frees the turn for the next one.
func (s *State) InviteDialogClosed() {
	s.inviteMu.Lock()
	s.inviteShowing = false
	s.inviteMu.Unlock()
}

// SetOnLockChanged registers the callback invoked on every interface-lock
// state transition (locked/unlocked), called once by main.go, never
// overridden at runtime.
func (s *State) SetOnLockChanged(cb func(locked bool)) {
	s.lockMu.Lock()
	s.onLockChanged = cb
	s.lockMu.Unlock()
}

// SetLockTimeout sets the inactivity threshold for automatic locking: 0
// disables it (never an automatic lock, only manual via Lock()). Applies
// IMMEDIATELY at runtime (read by CheckAutoLock's ticker, main.go),
// consistent with /sec-lock-timeout on desktop: the caller is responsible
// for persisting it separately (Preferences, effective on the next
// restart too) if it must survive an app restart.
func (s *State) SetLockTimeout(d time.Duration) {
	s.lockMu.Lock()
	s.lockTimeout = d
	s.lockMu.Unlock()
}

// SetNukeTimeout sets the "time" nuke trigger threshold: how long the
// interface may stay LOCKED before ShouldTimeNuke reports true. 0
// disables it. Same persistence contract as SetLockTimeout above.
func (s *State) SetNukeTimeout(d time.Duration) {
	s.lockMu.Lock()
	s.nukeTimeout = d
	s.lockMu.Unlock()
}

// NukeTimeout returns the current "time" nuke trigger threshold.
func (s *State) NukeTimeout() time.Duration {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	return s.nukeTimeout
}

// ShouldTimeNuke reports whether the interface has been LOCKED for
// longer than NukeTimeout, called by a dedicated ticker (main.go),
// same principle as CheckAutoLock. Unlike CheckAutoLock, no
// HasLockSecret gate: nuking is never pointless just because no lock
// secret happens to be configured.
func (s *State) ShouldTimeNuke() bool {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if !s.interfaceLocked || s.nukeTimeout <= 0 || s.lockedSinceAt.IsZero() {
		return false
	}
	return time.Since(s.lockedSinceAt) >= s.nukeTimeout
}

// LockTimeout returns the current inactivity threshold.
func (s *State) LockTimeout() time.Duration {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	return s.lockTimeout
}

// TouchActivity records a real operator interaction while the interface
// is NOT locked: called at every touch and every key by the mobile
// driver's input hook (main.go, mobile.SetInputHook), the Android
// equivalent of "m.lastActivityAt = time.Now()" at every tea.KeyMsg on
// the desktop TUI. No-op if already locked: a tap on the lock overlay
// itself must never reset its own expiry timer.
func (s *State) TouchActivity() {
	s.lockMu.Lock()
	if s.interfaceLocked {
		s.lockMu.Unlock()
		return
	}
	s.lastActivityAt = time.Now()
	s.lockMu.Unlock()
}

// InterfaceLocked reports whether the interface lock is currently active.
func (s *State) InterfaceLocked() bool {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	return s.interfaceLocked
}

// Lock activates the interface lock IMMEDIATELY (manual command or expired
// timeout) and notifies the registered callback: no-op if already locked.
func (s *State) Lock() {
	s.lockMu.Lock()
	if s.interfaceLocked {
		s.lockMu.Unlock()
		return
	}
	s.interfaceLocked = true
	s.lockedSinceAt = time.Now()
	cb := s.onLockChanged
	s.lockMu.Unlock()
	if cb != nil {
		cb(true)
	}
}

// Unlock deactivates the interface lock (secret verified) and resets the
// inactivity timer: no-op if already unlocked.
func (s *State) Unlock() {
	s.lockMu.Lock()
	if !s.interfaceLocked {
		s.lockMu.Unlock()
		return
	}
	s.interfaceLocked = false
	s.lastActivityAt = time.Now()
	cb := s.onLockChanged
	s.lockMu.Unlock()
	if cb != nil {
		cb(false)
	}
}

// SystemLock locks the interface on a lock signal from the OS (screen
// off). No-op without an open identity.
func (s *State) SystemLock() {
	if s.KS == nil {
		return
	}
	s.Lock()
}

// CheckAutoLock locks the interface if the configured inactivity threshold
// has been exceeded, called by a dedicated ticker (main.go, every few
// seconds, same principle as interfaceLockCheckInterval on the desktop
// TUI). No-op if locking is disabled (LockTimeout()==0), already locked,
// or with no open identity. The identity password always unlocks.
func (s *State) CheckAutoLock() {
	s.lockMu.Lock()
	locked := s.interfaceLocked
	timeout := s.lockTimeout
	idle := time.Since(s.lastActivityAt)
	s.lockMu.Unlock()
	if locked || timeout <= 0 || idle < timeout || s.KS == nil {
		return
	}
	s.Lock()
}

// TakeBootHeader reports whether the boot's version and component lines
// still have to be written to this Console, and marks them written: a new
// start attempt after "Cancel" does not repeat them. ResetIdentityState
// empties the Console and clears the mark.
func (s *State) TakeBootHeader() bool {
	s.consoleMu.Lock()
	defer s.consoleMu.Unlock()
	if s.bootHeaderDone {
		return false
	}
	s.bootHeaderDone = true
	return true
}
