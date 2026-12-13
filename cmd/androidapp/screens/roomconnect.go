package screens

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/knock"
	"neutrino/androidapp/security"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// groupNoJoinTimeout is how long after opening a group the host is asked
// whether to close it if no invitee has joined. The invite knocks go on
// past it (knock.Send, invite_queue_timeout) until the room is closed.
const groupNoJoinTimeout = 2 * time.Minute

// wakeScanInterval is how often runRoomWatchdog looks for a member to
// wake and checks whether the room connection probe is due.
const wakeScanInterval = 30 * time.Second

// pingWatchdogInterval/pingWatchdogTimeout regulate the probe of the room
// connection: one probe at most every pingWatchdogInterval, and only
// without frames received in that span; a pong later than
// pingWatchdogTimeout counts as a miss, and pingWatchdogMissThreshold
// consecutive misses force a reconnect. A single late pong is common on
// a Tor circuit under stress, not a sign of a dead connection.
const (
	pingWatchdogInterval      = time.Minute
	pingWatchdogTimeout       = pingWatchdogInterval / 2
	pingWatchdogMissThreshold = 2
)

// roomSlotBusyRetryInterval is the FIXED interval between attempts when
// client.ErrAlreadyConnectedElsewhere keeps us out of a room, the same
// value as tui.go:roomSlotBusyRetryInterval and
// chat.roomSlotBusyRetryInterval: the only event that resolves it is the
// OTHER device disconnecting, never a network issue.
const roomSlotBusyRetryInterval = 20 * time.Second

// ConnectRoom creates the client for a room (invite/knock or recalled
// group), connects and opens BuildRoomTab. Used by room_picker.go,
// groups.go ("Recall") and contacts.go ("Invite"). members is the room's
// known membership.
//
// The connection dials a WebSocket through Tor/I2P and may take minutes
// (slow network, hidden service not yet propagated, retries), so it always
// runs in a goroutine separate from the button tap: the caller is on
// Fyne's UI thread, where a synchronous network call would freeze the
// whole app. onConnected (optional, e.g. the knocks of "Recall" in
// groups.go) runs in the same background goroutine, after the tab opens.
//
// room.RunWithReconnect() starts here, once, NEVER from BuildRoomTab,
// which may be called again for the same *RoomState (back to an open
// room): a second start would split the reader of one connection between
// two goroutines.
//
// remoteAddr tells the host from the joiner: "" for whoever creates the
// room (Invite/Recall: connect to our own local server, where the room
// lives, as client.New(st.LocalHost, st.LocalPort, ...) in
// cmdInvite/cmdRecall), a network address (.onion or .b32.i2p) for whoever
// ACCEPTS someone else's invite (the host's address, knock.FromAddr, as
// client.New(knock.FromAddr, 80, ...) + SetDialer in cmdJoin).
func ConnectRoom(a fyne.App, st *appstate.State, groupID string, ratchetDH bool, members []shared.MemberInfo, remoteAddr string, hostPub []byte, onConnected func(*chat.RoomState)) {
	if refuseOffline(st) {
		return
	}
	// Joining until the room is registered or the connection fails: a
	// resent invite to this room meanwhile is dropped (AddPendingKnock).
	st.SetJoining(groupID, true)
	go func() {
		defer st.SetJoining(groupID, false)
		devicePub := st.KS.DevicePubKey()
		ctx, cancel := context.WithCancel(context.Background())
		var cli *client.Client
		if remoteAddr == "" {
			cli = client.New(st.LocalHost, st.LocalPort, st.KS.Username, groupID, ratchetDH, st.KS.RoomAuth(hostPub, groupID))
		} else {
			cli = client.New(remoteAddr, 80, st.KS.Username, groupID, ratchetDH, st.KS.RoomAuth(hostPub, groupID))
			cli.SetDialer(lazyIsolatedDialer(ctx, st.Transport, groupID))
		}
		// Reliable delivery: the same 3 parameters the desktop applies right after
		// each client.New (cmd/main.go).
		cli.SetPendingLimits(chat.PendingSlotLimit(), chat.MessageRetryDelay(), chat.PendingEscalationAge(), chat.MessageTTL())
		var err error
		for {
			// Joining a remote host makes the same attempts as cmdJoin in
			// tui.go (cli.ConnectWithRetry, 3 attempts): a first rendezvous
			// over Tor/I2P can stall past one attempt's timeout. The host's
			// connection to its own local server makes one, as cmdInvite.
			if remoteAddr == "" {
				err = cli.Connect(ctx)
			} else {
				err = cli.ConnectWithRetry(ctx, 3, nil)
			}
			if err == nil {
				break
			}
			// Slot taken by another of OUR devices in this room (one device per
			// identity per room, as tui.go:waitAndRetrySlot). No room tab exists yet
			// (the first connection has not succeeded), so the message goes to the
			// global Console. Retries at a fixed interval, indefinitely, until it
			// succeeds.
			if errors.Is(err, client.ErrAlreadyConnectedElsewhere) {
				wait := roomSlotBusyRetryInterval
				fyne.Do(func() {
					st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.err_room_slot_busy"), groupID, int(wait.Seconds())))
				})
				select {
				case <-ctx.Done():
					cancel()
					return
				case <-time.After(wait):
				}
				continue
			}
			cancel()
			fyne.Do(func() { ShowCopyableError(err, st) })
			return
		}
		room := &chat.RoomState{
			Cli:         cli,
			Ctx:         ctx,
			Cancel:      cancel,
			GroupID:     groupID,
			MyUsername:  st.KS.Username,
			MyKey:       client.MemberKeyOf(st.KS.IdentityPubKey()),
			MyDevicePub: devicePub,
			HostKey:     client.MemberKeyOf(hostPub),
			Members:     members,
			Progress:    st.Progress,
		}
		// "Unread" indicator of the room button in the shell (see
		// chat.RoomState.OnChatMessage and appstate.State.RoomAlert): it stays on
		// until the user taps THIS room's button (screens/shell.go: setActive
		// clears st.RoomAlert(tabName)); the app being in the foreground on
		// ANOTHER screen is not enough.
		room.OnChatMessage = func() {
			if st.ActiveTab() != groupID {
				st.SetRoomAlert(groupID, true)
			}
		}
		room.SetOnDangerNotice(func(pub []byte, host bool) bool { return memberDangerNotice(st, room, pub, host) })
		// OnNoJoinPrompt: host side only (remoteAddr == ""), and only with at
		// least one invitee besides ourselves (whoever ACCEPTS an invite has no
		// invitee to wait for). Fired both by a decline that exhausts all invitees
		// (security.applyInviteDeclined) and by the timeout below; see
		// RoomState.TryMarkNoJoinPrompted for the guard against a double popup.
		isHost := remoteAddr == ""
		room.OnNoJoinPrompt = func() {
			fyne.Do(func() { promptCloseNoJoinRoom(st, room) })
		}
		room.OnNotMember = func() {
			fyne.Do(func() { st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_not_room_member"), room.GroupID)) })
		}
		room.OnSendError = func(err error) {
			fyne.Do(func() { st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.send_error"), err.Error())) })
		}
		wireRoomHooks(st, room)
		st.RegisterRoom(room)
		go room.RunWithReconnect()
		if groupID != "" {
			go runRoomWatchdog(ctx, st, room)
		}
		if isHost && len(members) > 1 {
			go func() {
				select {
				case <-ctx.Done():
					return
				case <-time.After(groupNoJoinTimeout):
				}
				if room.AnyoneJoined() {
					return
				}
				if room.TryMarkNoJoinPrompted() && room.OnNoJoinPrompt != nil {
					room.OnNoJoinPrompt()
				}
			}()
		}
		fyne.Do(func() {
			// Permanent shell button, not a Push closable with "<" (see
			// appstate.State.AddRoomTab): a real room behaves like Console/Contacts.
			st.AddRoomTab(room.GroupID, func() fyne.CanvasObject { return BuildRoomTab(a, st, room) })
		})
		if onConnected != nil {
			onConnected(room)
		}
	}()
}

// runRoomWatchdog runs every wakeScanInterval for the room's lifetime:
// it sends a "wake" knock to the first member that is neither connected
// nor gone with /grp-exit (one per round), then probes the room
// connection when pingWatch says it is due, forcing a reconnect after
// pingWatchdogMissThreshold consecutive failed probes.
func runRoomWatchdog(ctx context.Context, st *appstate.State, room *chat.RoomState) {
	ticker := time.NewTicker(wakeScanInterval)
	defer ticker.Stop()
	var watch pingWatch
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if st.Transport != nil {
			for _, mem := range room.MembersSnapshot() {
				key := chat.MemberKey(mem)
				if key == room.MyKey || room.IsOnline(key) || room.MemberLeft(key) {
					continue
				}
				if len(mem.IdentityPub) != 32 {
					continue
				}
				targetAddr := st.AddressFromPub(ed25519.PublicKey(mem.IdentityPub))
				go func(targetAddr string, targetPub ed25519.PublicKey) {
					_ = knock.SendOnce(context.Background(), st.Transport, room.GroupID, targetAddr, targetPub, st.KS.SealKnockTo, shared.KnockPayload{
						Type:            "wake",
						FromUsername:    st.KS.Username,
						FromIdentityPub: st.KS.IdentityPubKey(),
						GroupID:         room.GroupID,
					})
				}(targetAddr, ed25519.PublicKey(mem.IdentityPub))
				break
			}
		}

		if room.Cli == nil || !watch.due(time.Now(), room.LastActivity()) {
			continue
		}
		pingCtx, cancel := context.WithTimeout(ctx, pingWatchdogTimeout)
		err := room.Cli.Ping(pingCtx)
		cancel()
		if watch.dead(err) {
			room.TriggerReconnect()
		}
	}
}

// pingWatch is runRoomWatchdog's probe state for one room.
type pingWatch struct {
	lastProbe time.Time
	misses    int
}

// due reports whether a probe is due at now. A frame received within
// pingWatchdogInterval counts as a successful probe.
func (w *pingWatch) due(now, lastActivity time.Time) bool {
	if now.Sub(lastActivity) < pingWatchdogInterval {
		w.lastProbe = now
		w.misses = 0
		return false
	}
	if now.Sub(w.lastProbe) < pingWatchdogInterval {
		return false
	}
	w.lastProbe = now
	return true
}

// dead records a probe outcome and reports whether it completes
// pingWatchdogMissThreshold consecutive misses.
func (w *pingWatch) dead(err error) bool {
	if err == nil {
		w.misses = 0
		return false
	}
	w.misses++
	if w.misses < pingWatchdogMissThreshold {
		return false
	}
	w.misses = 0
	return true
}

// promptCloseNoJoinRoom asks the host whether to close a room left
// without answers, as the groupNoJoinConfirmMode popup in tui.go. "Yes"
// closes the room (as confirmLeaveRoom, with no further confirmation: the
// host already answered THIS popup) only if still nobody has joined; "No"
// allows a new popup later (ResetNoJoinPrompted) if other pending answers
// arrive. The dialog closes by itself as soon as someone joins, so it
// can never close a room with members in it.
func promptCloseNoJoinRoom(st *appstate.State, room *chat.RoomState) {
	if room.AnyoneJoined() {
		room.ResetNoJoinPrompted()
		return
	}
	done := make(chan struct{})
	var once sync.Once
	answer := func(closeIt bool) {
		once.Do(func() {
			close(done)
			if closeIt && !room.AnyoneJoined() {
				closeRoom(st, room)
				return
			}
			room.ResetNoJoinPrompted()
		})
	}
	d := autoAskDialog(st, i18n.T("android.group_no_join_title"),
		leftAlignedMessage(fmt.Sprintf(i18n.T("android.group_no_join_body"), room.GroupID)),
		[]string{i18n.T("tui.group_no_join_close"), i18n.T("tui.group_no_join_wait")},
		func(c int) { answer(c == 0) })
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-room.Ctx.Done():
				return
			case <-t.C:
				if room.AnyoneJoined() {
					fyne.Do(func() {
						answer(false)
						d.Hide()
					})
					return
				}
			}
		}
	}()
}

// inviteNotDelivered reports in Console an invite knock to label that
// knock.Send could not deliver.
func inviteNotDelivered(st *appstate.State, label string, err error) {
	fyne.Do(func() {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_invite_not_delivered"), label, err.Error()))
	})
}

// lazyIsolatedDialer returns a DialContext on a circuit dedicated to
// token, built on its first call: on I2P building it creates a SAM
// session, a blocking network round-trip of tens of seconds. If the
// isolated dialer cannot be built, the transport's generic one is used.
func lazyIsolatedDialer(ctx context.Context, tr transport.Transport, token string) func(context.Context, string, string) (net.Conn, error) {
	var once sync.Once
	dial := tr.DialContext
	return func(dctx context.Context, network, addr string) (net.Conn, error) {
		once.Do(func() {
			if d, err := tr.DialerForToken(ctx, token); err == nil {
				dial = d
			}
		})
		return dial(dctx, network, addr)
	}
}

// wireRoomHooks connects room to the keystore (device keys, promotion of a
// member to contact) and to the popups of incoming files and contact
// cards. Called by ConnectRoom BEFORE the connection starts, so the first
// frames never find them missing.
func wireRoomHooks(st *appstate.State, room *chat.RoomState) {
	// File transfer progress bars live only in the "File" tab: room.Progress
	// is the SAME registry as st.Progress (Progress: st.Progress above), so
	// BuildFiles already shows every transfer of every room.
	// room.OnFileOfferReady/OnFileReadyToSave/OnContactCardReady are
	// confirmation and save popups, not progress bars.
	room.OnFileOfferReady = func(it *chat.IncomingTransfer) {
		fyne.Do(func() { offerIncomingFile(st, room, it) })
	}
	// Diagnostic trace in the Console for a failed transfer, so "reaches 100%
	// then says failed" comes with the reason, as on the desktop TUI.
	// Transfer progress goes to the Files page through the state, so the
	// page follows every room, also one opened after the page.
	room.OnFileProgress = st.FireFileProgress
	room.OnFileError = func(msg string) {
		fyne.Do(func() { st.AppendConsoleError(msg) })
	}
	// Our messages unconfirmed for a while: a first, soft warning in the
	// Console, as the desktop TUI (pending_escalation_notice).
	room.OnPendingEscalation = func() {
		fyne.Do(func() { st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.pending_escalation_notice"), room.GroupID)) })
	}
	// Life cycle of a send (offer sent, each acceptance or rejection,
	// completion) in the Console, as on the desktop TUI.
	room.OnFileInfo = func(msg string) {
		fyne.Do(func() { st.AppendConsoleEvent(msg) })
	}
	room.OnFileOfferExpired = func(it *chat.IncomingTransfer) {
		name := it.FileName
		if name == "" {
			name = i18n.T("tui.recv_file_meta_pending")
		}
		msg := fmt.Sprintf(i18n.T("tui.recv_file_offer_expired"), name, it.FromUser)
		fyne.Do(func() {
			closeIncomingFileDialog(it.TransferID)
			dropHeldOffer(it.TransferID)
			st.AppendConsoleEvent(msg)
		})
	}
	room.OnFileReadyToSave = func(fileName, from string, data []byte) {
		fyne.Do(func() { receiveFile(st, fileName, from, data) })
	}
	room.OnHostRevoked = func() {
		reportDanger(st, room, chat.MemberPub(room.HostKey))
		fyne.Do(func() {
			st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.room_host_device_revoked"), room.GroupID))
			closeRoom(st, room)
		})
	}
	room.OnContactCardReady = func(fromKey shared.HexKey, card *chat.ContactCard) {
		fromUser := memberDisplayName(st, room, fromKey)
		fyne.Do(func() { showIncomingContactCardDialog(st, fromUser, chat.MemberPub(fromKey), card) })
	}
	// OnFinalizePromotion saves the member as a contact from the card it
	// offered, exactly as a contact added from its card, as
	// finalizePromotion in tui.go.
	room.OnFinalizePromotion = func(memberKey shared.HexKey, card string) error {
		pub := chat.MemberPub(memberKey)
		if _, exists := st.KS.GetContactByPub(pub); exists {
			return nil // already promoted by another path (concurrent reentry)
		}
		label := room.MemberLabel(memberKey)
		c, err := security.ContactFromCard(label, "", pub, card)
		if err != nil {
			return err
		}
		if err := security.AddContact(st, c); err != nil {
			return err
		}
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.contact_added"), label))
		return nil
	}

	// OnContactDevicePub, as the matching block of parseMessage in tui.go: TOFU
	// on a contact's device public key, stored in st.KS only if different from
	// the known one. It returns true (the "[DEV:xx]" tag turns yellow) ONLY
	// when a known device is replaced by a different one, never on the first
	// TOFU adoption.
	room.OnContactDevicePub = func(memberKey shared.HexKey, devicePub []byte) bool {
		contact, ok := st.KS.GetContactByPub(chat.MemberPub(memberKey))
		if !ok {
			return false
		}
		known := len(contact.KnownDevicePub) > 0
		changed := !bytes.Equal(contact.KnownDevicePub, devicePub)
		if !changed {
			return false
		}
		st.KS.UpdateContactByPub(contact.IdentityPub, func(c *keystore.Contact) { c.KnownDevicePub = devicePub })
		_ = st.SaveKS()
		return known
	}
}
