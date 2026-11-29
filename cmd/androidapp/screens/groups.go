package screens

import (
	"bytes"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/knock"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// BuildGroups is the "saved groups" page (keystore.SavedGroup: member list
// only, NEVER the secret, regenerated at every recall). "Recall" sends a
// knock with a new secret to each member (as cmdRecall in tui.go);
// "Delete" removes the group from the local keystore only.
func BuildGroups(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_groups"))

	savedList := container.NewVBox()
	var content *fyne.Container
	var refreshSaved func()
	refreshSaved = func() {
		// The rebuilt list resizes only itself: the page is laid out
		// again so nothing below keeps the old position.
		if content != nil {
			defer content.Refresh()
		}
		savedList.RemoveAll()
		// Green dot: the group has a room open now (after a "Recall" or a direct
		// invite); gray: none. As renderGroupsList in tui.go (○/● dot).
		openIDs := make(map[string]bool)
		for _, r := range st.OpenRooms() {
			openIDs[r.GroupID] = true
		}
		for _, g := range st.KS.SavedGroupsSnapshot() {
			label := g.LocalName + " (" + fmt.Sprintf(i18n.T("tui.members_count"), len(g.Members)) + ")"
			group := g
			dotColor := colorNameMeta
			if openIDs[g.GroupID] {
				dotColor = theme.ColorNameSuccess
			}
			icon := widget.NewIcon(theme.NewColoredResource(theme.MediaRecordIcon(), dotColor))
			btn := widget.NewButton(wb(st.Win, label), func() {
				st.Nav.Push(func() fyne.CanvasObject { return buildSavedGroupDetail(a, st, group, refreshSaved) })
			})
			savedList.Add(container.NewHBox(icon, hug(btn)))
		}
	}
	refreshSaved()

	// Page "⋮" menu on the left, with "Saved groups" to its RIGHT on the same
	// row. Only general entries in the menu: Groups has no commands of its own
	// (Recall and Delete are direct actions on each row).
	topRow := container.NewHBox(hug(generalPageMenuButton(a, st)), widget.NewLabel(i18n.T("android.saved_groups_title")))
	content = container.NewVBox(
		topRow,
		widget.NewSeparator(),
		savedList,
	)
	return container.NewVScroll(content)
}

// buildSavedGroupDetail is the page reached by tapping a saved group in
// BuildGroups: member list, "Recall" (recallSavedGroup) and "Delete" (from
// the local keystore only, the group on the network is not touched).
// onChanged refreshes the BuildGroups list below (it stays on the
// navigation stack, hidden until the user goes back).
func buildSavedGroupDetail(a fyne.App, st *appstate.State, g keystore.SavedGroup, onChanged func()) fyne.CanvasObject {
	title := widget.NewLabel(g.LocalName)
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Wrapping = fyne.TextWrapWord
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	membersBox := container.NewVBox()
	var content *fyne.Container
	showMembers := func() {
		// The rebuilt list resizes only itself: the page is laid out
		// again so nothing below keeps the old position.
		if content != nil {
			defer content.Refresh()
		}
		membersBox.RemoveAll()
		for _, mb := range g.Members {
			memberLabel := widget.NewLabel(mb.Username)
			memberLabel.Wrapping = fyne.TextWrapWord
			membersBox.Add(memberLabel)
		}
	}
	showMembers()
	// onPruned takes the group as saved after members were removed at a
	// recall: this page and the list below it show it from then on.
	onPruned := func(pruned keystore.SavedGroup) {
		g = pruned
		showMembers()
		if onChanged != nil {
			onChanged()
		}
	}

	recallBtn := widget.NewButton(wb(st.Win, i18n.T("android.recall")), func() {
		recallSavedGroup(a, st, g, errLabel, onPruned)
	})
	delBtn := widget.NewButton(wb(st.Win, i18n.T("android.delete")), func() {
		key := g.GroupID
		if key == "" {
			key = g.LocalName
		}
		st.KS.DeleteSavedGroup(key)
		if err := st.SaveKS(); err != nil {
			errLabel.SetText(err.Error())
			return
		}
		if onChanged != nil {
			onChanged()
		}
		st.Nav.Pop()
	})

	// Page "⋮" menu BEFORE "<", leftmost. Both buttons have a fixed width (no
	// dynamic title on the same row), so the HBox cannot overflow.
	membersTitle := widget.NewLabel(i18n.T("android.saved_group_members_title"))
	membersTitle.Wrapping = fyne.TextWrapWord

	content = container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		errLabel,
		widget.NewSeparator(),
		membersTitle,
		membersBox,
		widget.NewSeparator(),
		hug(recallBtn),
		hug(delBtn),
	)
	return container.NewVScroll(content)
}

// recallSavedGroup reopens a saved group: a new per-member secret and a
// new invite (knock) to each member other than us, as cmdRecall in tui.go.
// The secret is never stored: it is generated and distributed again at
// every recall, even if members are still online with the previous
// session's secret (they stay in the same roomID, so in the same hub).
func recallSavedGroup(a fyne.App, st *appstate.State, g keystore.SavedGroup, errLabel *autoHideLabel, onPruned func(keystore.SavedGroup)) {
	recallSavedGroupSkipping(a, st, g, errLabel, nil, onPruned)
}

// recallAbsentMembers splits the members of g into the ones to invite
// (this identity and its contacts) and the ones no longer among the
// contacts that skip does not exclude yet.
func recallAbsentMembers(st *appstate.State, g keystore.SavedGroup, skip map[shared.HexKey]bool) (invite, absent []keystore.SavedGroupMember) {
	for _, mb := range g.Members {
		if !bytes.Equal(mb.IdentityPub, st.KS.IdentityPubKey()) {
			if _, ok := st.KS.GetContactByPub(mb.IdentityPub); !ok {
				if !skip[client.MemberKeyOf(mb.IdentityPub)] {
					absent = append(absent, mb)
				}
				continue
			}
		}
		invite = append(invite, mb)
	}
	return invite, absent
}

// askRecallAbsent names the members of g no longer among the contacts
// and asks whether to remove them from the saved group: yes removes them
// and recalls, no recalls without them (the question comes back next
// time), cancel does nothing. onPruned, if set, receives the group as
// saved after a yes.
func askRecallAbsent(a fyne.App, st *appstate.State, g keystore.SavedGroup, errLabel *autoHideLabel, skip map[shared.HexKey]bool, absent []keystore.SavedGroupMember, onPruned func(keystore.SavedGroup)) {
	names := make([]string, 0, len(absent))
	absentKeys := make(map[shared.HexKey]bool, len(absent))
	next := make(map[shared.HexKey]bool, len(skip)+len(absent))
	for k := range skip {
		next[k] = true
	}
	for _, mb := range absent {
		key := client.MemberKeyOf(mb.IdentityPub)
		names = append(names, mb.Username+" ·"+chat.KeyFingerprint(key))
		absentKeys[key] = true
		next[key] = true
	}
	list := strings.Join(names, ", ")
	var d *dialog.CustomDialog
	yes := widget.NewButton(wb(st.Win, i18n.T("android.yes")), func() {
		d.Hide()
		pruned, err := pruneSavedGroup(st, g, absentKeys)
		if err != nil {
			errLabel.SetText(err.Error())
			return
		}
		g = pruned
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.recall_absent_removed"), list, g.LocalName))
		if onPruned != nil {
			onPruned(g)
		}
		recallSavedGroupSkipping(a, st, g, errLabel, next, onPruned)
	})
	no := widget.NewButton(wb(st.Win, i18n.T("android.no")), func() {
		d.Hide()
		recallSavedGroupSkipping(a, st, g, errLabel, next, onPruned)
	})
	cancel := widget.NewButton(wb(st.Win, i18n.T("android.cancel")), func() { d.Hide() })
	body := leftAlignedMessage(fmt.Sprintf(i18n.T("android.recall_absent_prompt"), list, g.LocalName))
	d = dialog.NewCustomWithoutButtons(g.LocalName, container.NewVBox(body, hug(yes), hug(no), hug(cancel)), st.Win)
	d.Show()
}

// pruneSavedGroup saves g without the members whose member key is in
// drop and returns it as saved.
func pruneSavedGroup(st *appstate.State, g keystore.SavedGroup, drop map[shared.HexKey]bool) (keystore.SavedGroup, error) {
	kept := make([]keystore.SavedGroupMember, 0, len(g.Members))
	for _, mb := range g.Members {
		if !drop[client.MemberKeyOf(mb.IdentityPub)] {
			kept = append(kept, mb)
		}
	}
	g.Members = kept
	st.KS.AddSavedGroup(g)
	return g, st.SaveKS()
}

// recallSavedGroupSkipping is recallSavedGroup inviting nobody whose
// member key is in skip.
func recallSavedGroupSkipping(a fyne.App, st *appstate.State, g keystore.SavedGroup, errLabel *autoHideLabel, skip map[shared.HexKey]bool, onPruned func(keystore.SavedGroup)) {
	errLabel.SetText("")
	invite, absent := recallAbsentMembers(st, g, skip)
	if len(absent) > 0 {
		askRecallAbsent(a, st, g, errLabel, skip, absent, onPruned)
		return
	}
	if len(invite) < 2 {
		errLabel.SetText(fmt.Sprintf(i18n.T("tui.err_recall_nobody"), g.LocalName))
		return
	}
	g.Members = invite
	// No valid device known yet: same check as inviteSelectedBtn
	// (contacts.go) and cmdInvite (tui.go), a queued invite rather than a
	// handshake bound to fail.
	var pendingPubs [][]byte
	for _, mb := range g.Members {
		if bytes.Equal(mb.IdentityPub, st.KS.IdentityPubKey()) {
			continue
		}
		if _, ok := inviteAddrsFor(st, mb.IdentityPub); !ok {
			pendingPubs = append(pendingPubs, mb.IdentityPub)
		}
	}
	if len(pendingPubs) > 0 {
		// Same logic as sendGroupInviteToContacts: queue instead of failing.
		st.QueuePendingInvite(i18n.CommandName(client.CmdRecall), pendingPubs, func() {
			recallSavedGroupSkipping(a, st, g, errLabel, skip, onPruned)
		})
		return
	}

	st.Registry.AddMember(g.GroupID, st.KS.IdentityPubKey(), st.KS.Username)

	members := make([]shared.MemberInfo, 0, len(g.Members))
	members = append(members, shared.MemberInfo{Username: st.KS.Username, IdentityPub: st.KS.IdentityPubKey()})
	// target is a SINGLE device of a member: the invite goes to each valid
	// device.
	type target struct {
		netAddr  string
		pub      []byte
		mlkemPub []byte
		label    string
	}
	var targets []target
	for _, mb := range g.Members {
		if bytes.Equal(mb.IdentityPub, st.KS.IdentityPubKey()) {
			continue
		}
		var mlkemPub []byte
		if c, ok := st.KS.GetContactByPub(mb.IdentityPub); ok {
			mlkemPub = c.MLKEMPub
		}
		st.Registry.AddMember(g.GroupID, mb.IdentityPub, mb.Username)
		addrs, _ := inviteAddrsFor(st, mb.IdentityPub) // already checked above
		for _, addr := range addrs {
			targets = append(targets, target{addr, mb.IdentityPub, mlkemPub, contactNameWithUsername(st, mb.IdentityPub)})
		}
		members = append(members, shared.MemberInfo{Username: mb.Username, IdentityPub: mb.IdentityPub})
	}

	ratchetDH := len(members) == 2
	ConnectRoom(a, st, g.GroupID, ratchetDH, members, "", st.KS.IdentityPubKey(), func(room *chat.RoomState) {
		for _, t := range targets {
			go func(t target) {
				err := knock.Send(room.Ctx, st.Transport, g.GroupID, t.netAddr, t.pub, t.mlkemPub, st.KS.SealKnockTo, shared.KnockPayload{
					FromUsername:    st.KS.Username,
					FromIdentityPub: st.KS.IdentityPubKey(),
					FromAddr:        st.MyAddr,
					GroupID:         g.GroupID,
					Members:         members,
				})
				if err != nil && room.Ctx.Err() == nil {
					inviteNotDelivered(st, t.label, err)
				}
			}(t)
		}
	})
}
