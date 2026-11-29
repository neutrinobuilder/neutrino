package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/knock"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// inviteAddrsFor returns the addresses of the valid devices of a contact,
// so an invite fans out to each of them. ok=false if the contact is
// unknown or has no valid device.
func inviteAddrsFor(st *appstate.State, identityPub []byte) (addrs []string, ok bool) {
	if _, known := st.KS.GetContactByPub(identityPub); !known {
		return nil, false
	}
	addrs = st.KS.ContactAddresses(identityPub)
	return addrs, len(addrs) > 0
}

// acceptInvite enters the room of an accepted invite k, as joinKnock on
// desktop: at once when its host has a valid device, otherwise queued
// (State.QueuePendingJoin) and entered on its own as soon as a probe
// cycle finds the host ready, or expired after invite_queue_timeout.
func acceptInvite(a fyne.App, st *appstate.State, k shared.KnockPayload) {
	join := func() {
		ConnectRoom(a, st, k.GroupID, len(k.Members) == 2, k.Members, k.FromAddr, k.FromIdentityPub, nil)
	}
	if _, ok := inviteAddrsFor(st, k.FromIdentityPub); ok {
		join()
		return
	}
	st.QueuePendingJoin(&appstate.PendingJoin{
		HostPub:  k.FromIdentityPub,
		HostName: k.FromUsername,
		GroupID:  k.GroupID,
		Join:     func() { fyne.Do(join) },
	})
}

// memberDisplayName shows the local name if the member (identified by its
// member key) is a saved contact, otherwise the name it is known by in the
// room: a room member is not necessarily a contact (its identity is known
// from the invite).
func memberDisplayName(st *appstate.State, room *chat.RoomState, key shared.HexKey) string {
	if c, ok := st.KS.GetContactByPub(chat.MemberPub(key)); ok {
		return c.DisplayName()
	}
	if room == nil {
		return chat.KeyFingerprint(key)
	}
	return room.MemberName(key)
}

// isRoomHost reports whether we host room, the same condition as
// cmdReinvite/cmdAddMember in tui.go: the room must live on our local
// server, not on someone else's reached remotely (Tor or I2P).
func isRoomHost(room *chat.RoomState) bool {
	return room.Cli != nil && !room.Cli.IsRemote()
}

// BuildReinviteMember is the picker for /grp-reinvite: it lists the room's
// known members NOT connected now; a tap renews their secret (revoking the
// previous one, RoomRegistry.ReplaceSecret, never left valid indefinitely)
// and sends the invite again, as cmdReinvite in tui.go.
func BuildReinviteMember(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_reinvite"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back))
	title := widget.NewLabel(i18n.T("android.reinvite_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	if !isRoomHost(room) {
		errLabel.SetText(i18n.T("android.err_reinvite_host_only"))
		return container.NewVBox(backRow, title, errLabel)
	}

	list := container.NewVBox()
	for _, mb := range room.MembersSnapshot() {
		if key := chat.MemberKey(mb); key == room.MyKey || room.IsOnline(key) {
			continue
		}
		target := mb
		btn := widget.NewButton(wb(st.Win, memberDisplayName(st, room, chat.MemberKey(target))), func() {
			errLabel.SetText("")
			reinviteMember(st, room, target, errLabel)
		})
		list.Add(hug(btn))
	}
	if len(list.Objects) == 0 {
		errLabel.SetText(i18n.T("android.all_members_connected"))
	}

	content := container.NewVBox(backRow, title, errLabel, widget.NewSeparator(), list)
	return container.NewVScroll(content)
}

// reinviteMember sends the invite again to each valid device of target
// (fan-out, as cmdReinvite in tui.go). It runs on a goroutine separate
// from the tap (network I/O; knock.Send has its own retries). It stays on
// the screen if EVERY device fails (the user can retry) and goes back to
// the room as soon as one got the invite.
func reinviteMember(st *appstate.State, room *chat.RoomState, target shared.MemberInfo, errLabel *autoHideLabel) {
	go func() {
		targetKey := chat.MemberKey(target)
		addrs, ok := inviteAddrsFor(st, target.IdentityPub)
		if !ok {
			// Queue instead of failing. The retry must run on the SAME room: room is
			// the same object for the life of the room, so no tabIdx capture is
			// needed here (unlike the desktop).
			st.QueuePendingInvite(i18n.CommandName(client.CmdReinvite), [][]byte{target.IdentityPub}, func() {
				reinviteMember(st, room, target, errLabel)
			})
			return
		}
		var targetMLKEMPub []byte
		if c, ok := st.KS.GetContactByPub(target.IdentityPub); ok {
			targetMLKEMPub = c.MLKEMPub
		}
		st.Registry.AddMember(room.GroupID, target.IdentityPub, target.Username)
		var sent int
		var lastErr error
		for _, addr := range addrs {
			sendErr := knock.Send(room.Ctx, st.Transport, room.GroupID, addr, target.IdentityPub, targetMLKEMPub, st.KS.SealKnockTo, shared.KnockPayload{
				FromUsername:    st.KS.Username,
				FromIdentityPub: st.KS.IdentityPubKey(),
				FromAddr:        st.MyAddr,
				GroupID:         room.GroupID,
				Members:         room.MembersSnapshot(),
			})
			if sendErr != nil {
				lastErr = sendErr
				continue
			}
			sent++
		}
		displayName := memberDisplayName(st, room, targetKey)
		fyne.Do(func() {
			if sent == 0 {
				errLabel.SetText(fmt.Sprintf(i18n.T("android.err_reinvite_failed"), displayName, lastErr.Error()))
				return
			}
			showInfo(i18n.T("android.reinvite_title"), fmt.Sprintf(i18n.T("android.invite_sent"), displayName), st.Win)
			st.Nav.Pop()
		})
	}()
}

// BuildAddMember is the picker for /grp-add-member: it lists the contacts
// not yet in the room; a tap generates a secret for the new member,
// invites it and notifies the members already connected by broadcast, as
// cmdAddMember in tui.go. Only for the host and only in groups born with
// 3+ members (ratchetDH == false): a two-member room stays two-member,
// never a downgrade from ratchet to SenderKey.
func BuildAddMember(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_add_member"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back))
	title := widget.NewLabel(i18n.T("android.add_member_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	if !isRoomHost(room) {
		errLabel.SetText(i18n.T("android.err_add_member_host_only"))
		return container.NewVBox(backRow, title, errLabel)
	}
	if room.Cli.RatchetDH() {
		errLabel.SetText(i18n.T("android.err_add_member_ratchet_dh"))
		return container.NewVBox(backRow, title, errLabel)
	}

	memberSet := make(map[shared.HexKey]bool)
	for _, mb := range room.MembersSnapshot() {
		memberSet[chat.MemberKey(mb)] = true
	}
	// Reachability dot per candidate, as pickerItemDot in tui.go (default
	// branch): gray/green/red from st.ContactStatus.
	list := container.NewVBox()
	// LiveContacts() instead of st.KS.Contacts directly: the slice may be
	// replaced concurrently.
	for _, c := range st.LiveContacts() {
		if memberSet[client.MemberKeyOf(c.IdentityPub)] {
			continue
		}
		contact := c
		seenRes, _ := contactDotResources(st, contact.IdentityPub)
		icon := widget.NewIcon(seenRes)
		btn := widget.NewButton(wb(st.Win, contact.DisplayName()), func() {
			errLabel.SetText("")
			addMember(st, room, contact, errLabel)
		})
		list.Add(container.NewHBox(icon, hug(btn)))
	}
	if len(list.Objects) == 0 {
		errLabel.SetText(i18n.T("android.no_contacts_to_add_group"))
	}

	content := container.NewVBox(backRow, title, errLabel, widget.NewSeparator(), list)
	return container.NewVScroll(content)
}

// BuildBanMember is the picker for /grp-ban: it lists the room's members
// except ourselves; a tap asks for confirmation and removes the chosen
// member for good, as cmdBan in tui.go. Always a picker, never a typed
// name: every command with a contact or group parameter shows the picker.
func BuildBanMember(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_ban"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back))
	title := widget.NewLabel(i18n.T("android.ban_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	if !isRoomHost(room) {
		errLabel.SetText(i18n.T("android.err_ban_host_only"))
		return container.NewVBox(backRow, title, errLabel)
	}

	list := container.NewVBox()
	for _, mb := range room.MembersSnapshot() {
		target := chat.MemberKey(mb)
		if target == "" || target == room.MyKey {
			continue
		}
		// A member who already left, declined or was banned (MemberLeft) has no
		// secret to revoke: banMember would refuse with a generic "secret not
		// available" error. Leaving it out avoids a useless tap.
		if room.MemberLeft(target) {
			continue
		}
		display := memberDisplayName(st, room, target)
		btn := widget.NewButton(wb(st.Win, display), func() {
			showConfirm(i18n.T("android.ban_title"), fmt.Sprintf(i18n.T("android.ban_confirm_body"), display), func(ok bool) {
				if !ok {
					return
				}
				errLabel.SetText("")
				banMember(st, room, target, display, errLabel.SetText, func() { st.Nav.Pop() })
			}, st.Win)
		})
		list.Add(hug(btn))
	}
	if len(list.Objects) == 0 {
		errLabel.SetText(i18n.T("android.no_members_to_ban"))
	}

	content := container.NewVBox(backRow, title, errLabel, widget.NewSeparator(), list)
	return container.NewVScroll(content)
}

// BuildPromoteMember is the picker to promote a room member that is not a
// contact to a real contact, as cmdPromote in tui.go. Not host-only (unlike reinvite/add-member/ban above): anyone can
// promote an introduced member. An explicit human action is needed on BOTH
// sides: a tap here sends ONLY our half (rel_promote); the promotion
// completes when the other member does the same toward us
// (chat.RoomState.OnFinalizePromotion, room_tab.go).
func BuildPromoteMember(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_promote"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back))
	title := widget.NewLabel(i18n.T("android.promote_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	list := container.NewVBox()
	for _, mb := range room.MembersSnapshot() {
		target := chat.MemberKey(mb)
		if target == "" || target == room.MyKey {
			continue
		}
		if _, known := st.KS.GetContactByPub(mb.IdentityPub); known {
			continue
		}
		btn := widget.NewButton(wb(st.Win, memberDisplayName(st, room, target)), func() {
			errLabel.SetText("")
			promoteMember(st, room, target, errLabel)
		})
		list.Add(hug(btn))
	}
	if len(list.Objects) == 0 {
		errLabel.SetText(i18n.T("tui.no_members_to_promote"))
	}

	content := container.NewVBox(backRow, title, errLabel, widget.NewSeparator(), list)
	return container.NewVScroll(content)
}

// promoteMember sends our rel_promote to a member, on a goroutine separate
// from the tap (a write on the room's WS connection, as a chat message
// send, room_tab.go:send()). SendRelPromote returns false if the member's
// device is not recognized yet, the same error as on desktop
// (tui.err_promote_device_unknown): the user can only retry.
func promoteMember(st *appstate.State, room *chat.RoomState, key shared.HexKey, errLabel *autoHideLabel) {
	go func() {
		displayName := memberDisplayName(st, room, key)
		userID := room.Cli.LookupUserID(key)
		ok := room.SendRelPromote(room.Ctx, userID, key, st.KS.CardOf(nil))
		if !ok {
			fyne.Do(func() { errLabel.SetText(fmt.Sprintf(i18n.T("tui.err_promote_device_unknown"), displayName)) })
			return
		}
		fyne.Do(func() {
			showInfo(i18n.T("android.promote_title"), fmt.Sprintf(i18n.T("tui.promote_request_sent"), displayName), st.Win)
			st.Nav.Pop()
		})
	}()
}

// banMember performs the removal, as dispatchBan: it removes the member
// from the room on our own server (st.Registry, the same object used by
// the listening server, a direct call in the same process), so none of its
// devices can enter any more, and disconnects it if connected.
// onErr/onSuccess instead of touching a widget or the navigation directly,
// so other entry points can use it.
func banMember(st *appstate.State, room *chat.RoomState, key shared.HexKey, displayName string, onErr func(string), onSuccess func()) {
	if !room.HostedHere() || !room.IsMember(key) || room.IsBanned(key) {
		onErr(i18n.T("tui.err_ban_host_only"))
		return
	}
	userID := room.Cli.LookupUserID(key)
	st.Registry.RemoveMember(room.GroupID, chat.MemberPub(key))
	wasConnected := st.Registry.KickMember(room.GroupID, userID)
	room.SetMemberState(key, "banned")
	msgKey := "tui.ban_done"
	if !wasConnected {
		msgKey = "tui.ban_done_offline"
	}
	room.AppendLine(&chat.Line{System: true, Text: fmt.Sprintf(i18n.T(msgKey), displayName)})
	onSuccess()
}

// revokeContactRoomAccess revokes a contact's access to EVERY open room we
// host where it is a member: deleting a contact implies banning it from
// every room first, silently, with no separate confirmation. Same core as
// banMember above, reused without UI (onErr/onSuccess no-op). Only caller:
// the "Delete" button of buildContactDetail (contacts.go).
func revokeContactRoomAccess(st *appstate.State, identityPub []byte) {
	key := client.MemberKeyOf(identityPub)
	for _, room := range st.OpenRooms() {
		if !room.HostedHere() || !room.IsMember(key) || room.IsBanned(key) {
			continue
		}
		banMember(st, room, key, memberDisplayName(st, room, key), func(string) {}, func() {})
	}
}

// addMember invites the new member's valid devices (fan-out), updates our
// local membership at once (room.AddMember, so the new member also appears
// in our own view) and finally notifies the members already connected by
// broadcast (best-effort, normal SenderKey channel, does not affect the
// command's result) so they update their membership: the new member gets
// it anyway at join ("init" frame).
func addMember(st *appstate.State, room *chat.RoomState, c keystore.Contact, errLabel *autoHideLabel) {
	go func() {
		addrs, ok := inviteAddrsFor(st, c.IdentityPub)
		if !ok {
			// Queue instead of failing, as reinviteMember above.
			st.QueuePendingInvite(i18n.CommandName(client.CmdAddMember), [][]byte{c.IdentityPub}, func() {
				addMember(st, room, c, errLabel)
			})
			return
		}
		newMember := shared.MemberInfo{Username: c.Username, IdentityPub: c.IdentityPub}
		st.Registry.AddMember(room.GroupID, c.IdentityPub, c.Username)
		var sent int
		var lastErr error
		for _, addr := range addrs {
			sendErr := knock.Send(room.Ctx, st.Transport, room.GroupID, addr, c.IdentityPub, c.MLKEMPub, st.KS.SealKnockTo, shared.KnockPayload{
				FromUsername:    st.KS.Username,
				FromIdentityPub: st.KS.IdentityPubKey(),
				FromAddr:        st.MyAddr,
				GroupID:         room.GroupID,
				Members:         room.MembersSnapshot(),
			})
			if sendErr != nil {
				lastErr = sendErr
				continue
			}
			sent++
		}
		displayName := c.DisplayName()
		if sent == 0 {
			fyne.Do(func() {
				errLabel.SetText(fmt.Sprintf(i18n.T("android.err_add_member_knock_failed"), displayName, lastErr.Error()))
			})
			return
		}
		room.AddMember(newMember)
		if announceErr := room.AnnounceMemberAdded(room.Ctx, newMember); announceErr != nil {
			fyne.Do(func() { ShowCopyableError(announceErr, st) })
		}
		fyne.Do(func() {
			showInfo(i18n.T("android.add_member_title"), fmt.Sprintf(i18n.T("android.member_added"), displayName), st.Win)
			st.Nav.Pop()
		})
	}()
}
