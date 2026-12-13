package screens

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/knock"
	"neutrino/androidapp/security"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// BuildContacts is the contact address book: add by pasting
// nu://username/key (same format and parsing as room_picker.go), rename
// (local name) and delete, as cmdAddContact/cmdEdit/cmdDelContact in
// tui.go: additions and deletions go through
// security.AddContact/DeleteContact, which keep the decoy identity's
// mirrored address book in step, as on desktop.
func BuildContacts(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_contacts"))

	// Multiple selection to invite several contacts into one group room
	// without opening each one (unlike inviteBtn in buildContactDetail, one
	// contact at a time), the Android equivalent of /grp-invite <user1>
	// [user2…] (CmdInvite). No Disable()/Enable() on the button by selection:
	// the theme's "disabled" color has too little text/background contrast,
	// especially in dark. It stays tappable; with an empty selection OnTapped
	// below is a no-op (len(targets) == 0).
	selected := map[shared.HexKey]bool{}
	inviteSelectedBtn := widget.NewButton(wb(st.Win, i18n.T("android.invite_selected")), nil)
	updateInviteSelectedBtn := func() {
		if len(selected) == 0 {
			inviteSelectedBtn.SetText(i18n.T("android.invite_selected"))
			return
		}
		inviteSelectedBtn.SetText(fmt.Sprintf(i18n.T("android.invite_selected_n"), len(selected)))
	}

	list := container.NewVBox()
	// dotUpdaters: one updater per visible row, refilled at each full
	// refresh(), used by refreshDots below to update ONLY the seen / seen-by
	// icons at each probe cycle without rebuilding list (which would clear
	// selected and lose a multiple selection in progress).
	var dotUpdaters []func()
	var content *fyne.Container
	// shownPrint is contactsPrint of the address book the list was last
	// built from: the contacts tick rebuilds the list when it differs
	// (a contact added, deleted, renamed or verified elsewhere, e.g. by a
	// sibling's identity update).
	var shownPrint string
	var refresh func()
	refresh = func() {
		// Rebuilding list resizes only list itself: the page (content) is
		// laid out again explicitly, otherwise the rows below keep the old
		// height and the new rows overlap them.
		if content != nil {
			defer content.Refresh()
		}
		list.RemoveAll()
		dotUpdaters = nil
		live := st.LiveContacts()
		shownPrint = contactsPrint(live)
		// The selection in progress survives the rebuild for the contacts
		// still in the address book.
		present := make(map[shared.HexKey]bool, len(live))
		for _, c := range live {
			present[shared.KeyOf(c.IdentityPub)] = true
		}
		for k := range selected {
			if !present[k] {
				delete(selected, k)
			}
		}
		updateInviteSelectedBtn()
		// Grouped by trust level, from most to least trusted, as
		// renderContactList in tui.go: the four levels come only from
		// Verified+IntroducedBy (keystore.Contact.TrustLevel), no transitive trust.
		groups := map[keystore.TrustLevel][]keystore.Contact{}
		// ContactsSnapshot(), not st.KS.Contacts directly: built on the UI thread
		// but may run concurrently with a background goroutine (probe, rotation,
		// sync) that changes the address book.
		for _, c := range live {
			lvl := c.TrustLevel()
			groups[lvl] = append(groups[lvl], c)
		}
		// TrustDanger (key conflict) ALWAYS comes first: as a trust VALUE it is
		// the lowest, but as URGENCY it prevails over any other group, "not
		// verified" included (a contact never verified is normal, one in conflict
		// is an anomaly), see keystore.TrustDanger.
		levels := []keystore.TrustLevel{
			keystore.TrustDanger,
			keystore.TrustVerifiedIntroduced,
			keystore.TrustVerified,
			keystore.TrustIntroduced,
			keystore.TrustUnknown,
		}
		headerKeys := map[keystore.TrustLevel]string{
			keystore.TrustDanger:             "tui.contacts_group_danger",
			keystore.TrustVerifiedIntroduced: "tui.contacts_group_verified_introduced",
			keystore.TrustVerified:           "tui.contacts_group_verified",
			keystore.TrustIntroduced:         "tui.contacts_group_introduced",
			keystore.TrustUnknown:            "tui.contacts_group_unknown",
		}
		// Red/yellow/green, as renderContactList in tui.go: the two "verified"
		// levels share green, differing only in whether the contact was also
		// introduced by another contact.
		headerImportance := map[keystore.TrustLevel]widget.Importance{
			keystore.TrustDanger:             widget.DangerImportance,
			keystore.TrustVerifiedIntroduced: widget.SuccessImportance,
			keystore.TrustVerified:           widget.SuccessImportance,
			keystore.TrustIntroduced:         widget.WarningImportance,
			keystore.TrustUnknown:            widget.DangerImportance,
		}
		for _, lvl := range levels {
			contacts := groups[lvl]
			if len(contacts) == 0 {
				continue
			}
			header := widget.NewLabel(i18n.T(headerKeys[lvl]))
			header.Wrapping = fyne.TextWrapWord
			header.TextStyle = fyne.TextStyle{Bold: true}
			header.Importance = headerImportance[lvl]
			list.Add(header)
			for _, c := range contacts {
				label := contactLineLabel(c)
				username := c.Username
				pub := c.IdentityPub
				btn := widget.NewButton("", func() {
					st.Nav.Push(func() fyne.CanvasObject { return buildContactDetail(a, st, pub, refresh) })
				})
				// widget.Check has a fixed inner padding on both sides of the icon
				// (checkRenderer.MinSize) that no zero-gap HBox can remove; the
				// tappableIcon pattern of seenIcon/ackIcon (no padding of its own) keeps
				// checkbox and dots close together.
				checked := selected[shared.KeyOf(pub)]
				checkRes := theme.CheckButtonIcon()
				if checked {
					checkRes = theme.CheckButtonCheckedIcon()
				}
				var checkIcon *tappableIcon
				checkIcon = newTappableIcon(checkRes, func() {
					checked = !checked
					if checked {
						checkIcon.SetResource(theme.CheckButtonCheckedIcon())
						selected[shared.KeyOf(pub)] = true
					} else {
						checkIcon.SetResource(theme.CheckButtonIcon())
						delete(selected, shared.KeyOf(pub))
					}
					updateInviteSelectedBtn()
				})
				seenRes, ackRes := contactDotResources(st, pub)
				// A tap on a dot shows the live state of THAT contact and the general
				// legend in a single popup (also a small help).
				seenIcon := newTappableIcon(seenRes, func() {
					seenText, _ := contactDotText(st, pub, username)
					showHelpDialog(i18n.T("android.dot_seen_title"),
						seenText+"\n\n"+i18n.T("android.dot_legend_seen"), st.Win)
				})
				ackIcon := newTappableIcon(ackRes, func() {
					_, ackText := contactDotText(st, pub, username)
					showHelpDialog(i18n.T("android.dot_ack_title"),
						ackText+"\n\n"+i18n.T("android.dot_legend_ack"), st.Win)
				})
				dotUpdaters = append(dotUpdaters, func() {
					seenRes, ackRes := contactDotResources(st, pub)
					seenIcon.SetResource(seenRes)
					ackIcon.SetResource(ackRes)
				})
				// Compact row: checkbox and dots with zero spacing
				// (layout.NewCustomPaddedHBoxLayout(0), not container.NewHBox, which always
				// puts theme.Padding() between children).
				checkAndDots := container.New(layout.NewCustomPaddedHBoxLayout(0), checkIcon, seenIcon, ackIcon)
				// In the center of the Border, leadingButton is stretched to the right
				// edge, so the whole row is tappable, border included (hug() would anchor
				// it to the label's width, leaving the right part of the row outside the
				// tappable area).
				list.Add(container.NewBorder(nil, nil, checkAndDots, nil, leadingButton(btn, wbReserve(st.Win, label, checkAndDots.MinSize().Width+theme.Padding()))))
			}
		}
	}
	refresh()
	// Registered AFTER the first refresh() (dotUpdaters already filled): at
	// each probe/ack cycle it updates only the dot colors, see dotUpdaters
	// above, unless the address book changed since the list was built,
	// then it rebuilds the list (selection kept, see refresh).
	st.SetOnContactsTick(func() {
		fyne.Do(func() {
			if contactsPrint(st.LiveContacts()) != shownPrint {
				refresh()
				return
			}
			for _, u := range dotUpdaters {
				u()
			}
		})
	})

	inviteSelectedBtn.OnTapped = func() {
		pubs := make([][]byte, 0, len(selected))
		for p := range selected {
			pubs = append(pubs, p.Bytes())
		}
		sendGroupInviteToContacts(a, st, pubs)
	}

	// Multi-line with word wrapping: both the hint and a pasted nu:// URI
	// are longer than the screen width.
	peerURI := widget.NewMultiLineEntry()
	peerURI.Wrapping = fyne.TextWrapWord
	peerURI.SetMinRowsVisible(2)
	peerURI.SetPlaceHolder(i18n.T("android.peer_uri_prompt"))
	addBtn := widget.NewButton(wb(st.Win, i18n.T("android.add_contact")), func() {
		addContactFromURI(st, peerURI.Text, func() {
			peerURI.SetText("")
			refresh()
		})
	})
	qrBtn := widget.NewButton(wb(st.Win, i18n.T("android.read_qr")), func() {
		showQrSourceDialog(st, func(uri string) {
			addContactFromURI(st, uri, refresh)
		})
	})
	// Panel "⋮" menu: specific "cnt" commands FIRST (none for now: /cnt-add,
	// /cnt-edit, /cnt-del are direct UI below), universalPageItems ALWAYS
	// last, never the application commands (appMenuItems).
	cntMenuBtn := newOverflowMenuButton(st, func() []*fyne.MenuItem { return universalPageItems(st) })
	// "Saved contacts" to the RIGHT of the menu button, on the same row.
	topRow := container.NewHBox(cntMenuBtn, widget.NewLabel(i18n.T("android.saved_contacts_title")))

	// Page order: menu and "Saved contacts" header, followed by the list
	// itself (split by trust level, see refresh above); then "Invite
	// selected"; finally the add form, with the "Add contact" button BEFORE
	// the input field.
	content = container.NewVBox(
		topRow,
		list,
		widget.NewSeparator(),
		hug(inviteSelectedBtn),
		widget.NewSeparator(),
		hug(addBtn),
		peerURI,
		hug(qrBtn),
	)
	return container.NewVScroll(content)
}

// sendGroupInviteToContacts creates a new group and invites the contacts
// with identity keys pubs, as cmdInvite in tui.go. A package function
// (rather than a closure on inviteSelectedBtn.OnTapped) so it can be called
// again as the retry of a queued invite (QueuePendingInvite) once the
// contacts not yet ready have a valid device.
func sendGroupInviteToContacts(a fyne.App, st *appstate.State, pubs [][]byte) {
	var targets []keystore.Contact
	for _, pub := range pubs {
		if c, ok := st.KS.GetContactByPub(pub); ok {
			targets = append(targets, c)
		}
	}
	if len(targets) == 0 {
		return
	}
	// No valid device known yet: no hard error, the invite restarts by
	// itself (QueuePendingInvite/RetryPendingInvites).
	var pendingPubs [][]byte
	for _, c := range targets {
		if _, ok := inviteAddrsFor(st, c.IdentityPub); !ok {
			pendingPubs = append(pendingPubs, c.IdentityPub)
		}
	}
	if len(pendingPubs) > 0 {
		st.QueuePendingInvite(i18n.CommandName(client.CmdInvite), pendingPubs, func() {
			sendGroupInviteToContacts(a, st, pubs)
		})
		return
	}
	groupIDBytes, err := shared.RandomBytes(4)
	if err != nil {
		ShowCopyableError(err, st)
		return
	}
	groupID := hex.EncodeToString(groupIDBytes)
	// The host enters its own room like every other member, as cmdInvite
	// in tui.go: invited on its own server, authenticated by its device.
	st.Registry.AddMember(groupID, st.KS.IdentityPubKey(), st.KS.Username)

	// target is a SINGLE device of a contact: the invite goes to each valid
	// device of each contact, never a single chosen device.
	type target struct {
		netAddr string
		pub     ed25519.PublicKey
		label   string
	}
	members := []shared.MemberInfo{{Username: st.KS.Username, IdentityPub: st.KS.IdentityPubKey()}}
	var knockTargets []target
	for _, c := range targets {
		st.Registry.AddMember(groupID, c.IdentityPub, c.Username)
		addrs, _ := inviteAddrsFor(st, c.IdentityPub)
		for _, addr := range addrs {
			knockTargets = append(knockTargets, target{addr, ed25519.PublicKey(c.IdentityPub), contactNameWithUsername(st, c.IdentityPub)})
		}
		members = append(members, shared.MemberInfo{Username: c.Username, IdentityPub: c.IdentityPub})
	}

	// ratchetDH turns on only for rooms of exactly two members (host and one
	// invitee).
	ratchetDH := len(members) == 2
	ConnectRoom(a, st, groupID, ratchetDH, members, "", st.KS.IdentityPubKey(), func(room *chat.RoomState) {
		for _, t := range knockTargets {
			go func(t target) {
				err := knock.Send(room.Ctx, st.Transport, groupID, t.netAddr, t.pub, st.KS.SealKnockTo, shared.KnockPayload{
					FromUsername:    st.KS.Username,
					FromIdentityPub: st.KS.IdentityPubKey(),
					FromAddr:        st.MyAddr,
					GroupID:         groupID,
					Members:         members,
				})
				if err != nil && room.Ctx.Err() == nil {
					inviteNotDelivered(st, t.label, err)
				}
			}(t)
		}
	})
}

// addContactFromURI runs the common /cnt-add pipeline: it parses the
// nu://username/key URI, validates it (not ourselves, not already
// present), SHOWS the data read (username, key, PQC) and asks for explicit
// confirmation (showConfirm, helpdialog.go), never silently saving a key
// read from an external source (QR code, pasted text); only after a yes it
// asks for the local name (ShowTextPrompt) and saves. Called both by the
// "paste URI" field (addBtn above) and by the "Read QR code" flow (file or
// camera, showQrSourceDialog).
func addContactFromURI(st *appstate.State, uri string, onDone func()) {
	username, pub, mlkemPub, mldsaPub, card, err := parsePeerURI(uri)
	if err != nil {
		ShowCopyableError(err, st)
		return
	}
	if bytes.Equal(pub, st.KS.IdentityPubKey()) {
		ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_contact_is_self")), st)
		return
	}
	// The unique identifier of a contact is its IdentityPub, not the
	// self-declared name (anyone can recreate an identical one, e.g. after a
	// /sec-nukex and a new identity), as contactExists(pub []byte) in tui.go:
	// contacts with the same name and different URIs must coexist.
	if _, exists := st.KS.GetContactByPub(pub); exists {
		ShowCopyableError(fmt.Errorf(i18n.T("android.err_contact_exists"), username), st)
		return
	}
	pqcDisplay := i18n.T("android.none_label")
	switch {
	case len(mlkemPub) > 0 && len(mldsaPub) > 0:
		pqcDisplay = "ML-KEM-768 + ML-DSA-65"
	case len(mlkemPub) > 0:
		pqcDisplay = "ML-KEM-768"
	case len(mldsaPub) > 0:
		pqcDisplay = "ML-DSA-65"
	}
	body := fmt.Sprintf(i18n.T("android.add_contact_confirm_body"),
		username, base64.StdEncoding.EncodeToString(pub), pqcDisplay)
	showConfirm(i18n.T("android.add_contact_confirm_title"), body, func(ok bool) {
		if !ok {
			return
		}
		ShowTextPrompt(i18n.T("android.rename_contact_title"), username, username, st.Win, func(localName string) {
			c, err := security.ContactFromCard(username, localName, pub, card)
			if err != nil {
				ShowCopyableError(err, st)
				return
			}
			if err := security.AddContact(st, c); err != nil {
				ShowCopyableError(err, st)
				return
			}
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.contact_added"), localName+" ("+username+")"))
			if onDone != nil {
				onDone()
			}
		})
	}, st.Win)
}

// nameFieldTruncLen is the same maximum width (in runes) the desktop uses
// for LocalName/Username in the natural-width form of the name
// (maxLocalNameLen/maxUsernameDisplayLen, tui.go), reproduced here because
// those identifiers are not exported.
const nameFieldTruncLen = 14

// localNamePlaceholder follows renderContactLine/renderInvitePicker in
// tui.go: an unset LocalName NEVER silently falls back to Username, a
// quoted placeholder is shown instead. This is the natural-width variant
// (truncName, not padName): an Android button is not a fixed-column table,
// as in the desktop's own popups (renderInvitePicker).
func localNamePlaceholder(c keystore.Contact) string {
	if c.LocalName == "" {
		return `"…"`
	}
	name := c.LocalName
	if r := []rune(name); len(r) > nameFieldTruncLen {
		name = string(r[:nameFieldTruncLen])
	}
	return `"` + name + `"`
}

func truncUsername(username string) string {
	if r := []rune(username); len(r) > nameFieldTruncLen {
		return string(r[:nameFieldTruncLen])
	}
	return username
}

// contactLineLabel follows the format of renderContactLine in tui.go on
// the contact button: "HH:MM \"name\" (username) [xxxxxxxx]", WITHOUT
// the two "seen" / "seen by" dots (from keystore.Contact.LastSeenAt/
// LastAckAt), drawn separately as real icons next to the button: an emoji
// glyph in a widget.Button's Text depends on the system font for its color
// and may appear as a gray placeholder, the same for both states. The time
// shown is the more recent of the two signals.
func contactLineLabel(c keystore.Contact) string {
	timeStr := "--:--"
	switch {
	case c.LastSeenAt.IsZero() && c.LastAckAt.IsZero():
		// stays "--:--"
	case c.LastAckAt.After(c.LastSeenAt):
		timeStr = i18n.FormatContactTimestamp(c.LastAckAt)
	default:
		timeStr = i18n.FormatContactTimestamp(c.LastSeenAt)
	}
	label := fmt.Sprintf("%s %s (%s)", timeStr, localNamePlaceholder(c), truncUsername(c.Username))
	if c.Verified {
		label += " ✓"
	}
	label += " [" + rootTagPadded(c) + "]"
	return label
}

// rootTagPadded returns the fingerprint of c's identity root, padded to
// 8 characters (blank while its root is unknown), as renderContactLine
// in tui.go.
func rootTagPadded(c keystore.Contact) string {
	tag := c.RootTag()
	for len(tag) < 8 {
		tag += " "
	}
	return tag
}

// contactDots returns the state of the two reachability signals (seen /
// seen by) as colored icons; see contactLineLabel for why they are not in
// the button text.
//
// LIVE state (st.ContactStatus, never keystore.Contact.LastSeenAt/
// LastAckAt directly), as renderContactLine/dot1-dot2 in tui.go:
// LastSeenAt is a "never/when" record that never goes back to zero once
// set, while st.ContactStatus reflects only the last probe cycle.
func contactDotResources(st *appstate.State, pub []byte) (seen, ack fyne.Resource) {
	online, knownOnline, seenByPeer, _ := st.ContactStatus(pub)
	// "Never probed" is gray (colorNameMeta), as the gray ◌ (styleMeta) of the
	// desktop TUI: a contact not yet tried is the starting condition, not a
	// failure, distinct both from green (reached) and from the normal text
	// color. "Probed and unreachable" is red (✗ on the desktop TUI).
	switch {
	case !knownOnline:
		seen = theme.NewColoredResource(theme.MediaRecordIcon(), colorNameMeta)
	case online:
		seen = theme.NewSuccessThemedResource(theme.MediaRecordIcon())
	default:
		seen = theme.NewErrorThemedResource(theme.MediaRecordIcon())
	}
	// dot2 is independent of dot1 (not subordinate to online), as
	// contactState.seenByPeer in tui.go: nil = unknown, true = confirmed,
	// false = no confirmation despite repeated attempts.
	switch {
	case seenByPeer == nil:
		ack = theme.NewColoredResource(theme.MediaRecordIcon(), colorNameMeta)
	case *seenByPeer:
		ack = theme.NewSuccessThemedResource(theme.MediaRecordIcon())
	default:
		ack = theme.NewErrorThemedResource(theme.MediaRecordIcon())
	}
	return seen, ack
}

// contactDotText describes in words a contact's live state (same source
// as contactDotResources, st.ContactStatus), shown when the matching dot
// (tappableIcon) is tapped, with the general legend
// (android.dot_legend_seen/ack) in the same popup.
func contactDotText(st *appstate.State, pub []byte, username string) (seenText, ackText string) {
	online, knownOnline, seenByPeer, _ := st.ContactStatus(pub)
	switch {
	case !knownOnline:
		seenText = fmt.Sprintf(i18n.T("android.dot_seen_never"), username)
	case online:
		seenText = fmt.Sprintf(i18n.T("android.dot_seen_online"), username)
	default:
		seenText = fmt.Sprintf(i18n.T("android.dot_seen_offline"), username)
	}
	switch {
	case seenByPeer == nil:
		ackText = fmt.Sprintf(i18n.T("android.dot_ack_no"), username)
	case *seenByPeer:
		ackText = fmt.Sprintf(i18n.T("android.dot_ack_yes"), username)
	default:
		ackText = fmt.Sprintf(i18n.T("android.dot_ack_asymmetry"), username)
	}
	return seenText, ackText
}

// buildContactDetail is the page reached by tapping a contact in
// BuildContacts: Safety Number (shown directly, as
// cmdVerifySafety/applyVerification in tui.go; the code is compared in
// full over an out-of-band channel, never inside the app), a field to
// rename, a button to delete. onChanged refreshes the BuildContacts list
// below (it stays on the navigation stack, hidden until the user goes
// back). The contact is resolved by IdentityPub, never by Username (two
// contacts may share a Username, and a name lookup would always return the
// FIRST namesake whatever row was tapped).
func buildContactDetail(a fyne.App, st *appstate.State, pub []byte, onChanged func()) fyne.CanvasObject {
	c, ok := st.KS.GetContactByPub(pub)
	if !ok {
		st.Nav.Pop()
		return container.NewVBox()
	}
	username := c.Username
	// c is a copy: reload re-reads it after an action that changed the
	// contact, before the page reflects the new state.
	reload := func() {
		if cur, ok := st.KS.GetContactByPub(pub); ok {
			c = cur
		}
	}

	// Declared here, assigned only at the end (after all blocks are built):
	// the identityToggleBtn/safetyToggleBtn toggles below call
	// content.Refresh() in their OnTapped, and a Go local identifier must exist
	// textually BEFORE a closure references it, even if assigned later.
	var content *fyne.Container

	// "name" (username) [xxxxxxxx] on the same row, as
	// contactLineLabel/renderContactLine in tui.go, not three separate lines.
	contactTitle := func(cc *keystore.Contact) string {
		return fmt.Sprintf("%s (%s) [%s]", localNamePlaceholder(*cc), truncUsername(cc.Username), rootTagPadded(*cc))
	}
	title := widget.NewLabel(contactTitle(&c))
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Wrapping = fyne.TextWrapWord
	back := widget.NewButton("<", func() { st.Nav.Pop() })

	// Trust state on this page, so "Mark verified" shows its result here and
	// not only in the colored group of the list below. Same red/yellow/green
	// scheme as the group headers in BuildContacts (TrustLevel to Importance).
	trustLabel := widget.NewLabel("")
	trustLabel.Wrapping = fyne.TextWrapWord
	trustLabel.TextStyle = fyne.TextStyle{Bold: true}
	refreshTrust := func() {
		reload()
		switch c.TrustLevel() {
		case keystore.TrustDanger:
			trustLabel.Importance = widget.DangerImportance
			trustLabel.SetText(i18n.T("tui.contacts_group_danger"))
		case keystore.TrustVerifiedIntroduced:
			trustLabel.Importance = widget.SuccessImportance
			trustLabel.SetText(i18n.T("tui.contacts_group_verified_introduced"))
		case keystore.TrustVerified:
			trustLabel.Importance = widget.SuccessImportance
			trustLabel.SetText(i18n.T("tui.contacts_group_verified"))
		case keystore.TrustIntroduced:
			trustLabel.Importance = widget.WarningImportance
			trustLabel.SetText(i18n.T("tui.contacts_group_introduced"))
		default:
			trustLabel.Importance = widget.DangerImportance
			trustLabel.SetText(i18n.T("tui.contacts_group_unknown"))
		}
	}
	refreshTrust()

	// ── Identity (URI, address, last connection) ──
	// The contact's full identifiers on its page (the whole URI, not only the
	// last 8 characters of the title above); the same URI as /cnt-info.
	identityURI := client.IdentityURI(c.Username, st.KS.CardOf(c.IdentityPub))
	// TextWrapBreak, not TextWrapWord: uri/addr/rel are each a single token
	// without spaces, so WrapWord has no place to break them. WrapBreak
	// breaks at character level.
	uriLabel := widget.NewLabel("uri:   " + identityURI)
	uriLabel.Wrapping = fyne.TextWrapBreak
	// The same "Copy" button as share.go (own identity), here for the
	// contact's URI, so it can be pasted elsewhere.
	copyURIBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy")), func() {
		a.Clipboard().SetContent(identityURI)
	})
	var page *container.Scroll
	toEnd, toStart := uriJumpButtons(st, &page)
	identityItems := []fyne.CanvasObject{hug(toEnd), uriLabel, hug(toStart), hug(copyURIBtn)}
	if len(c.IdentityPub) == 32 {
		addrLabel := widget.NewLabel("addr:  " + st.AddressFromPub(ed25519.PublicKey(c.IdentityPub)))
		addrLabel.Wrapping = fyne.TextWrapBreak
		identityItems = append(identityItems, addrLabel)
	}
	var lastSeenText string
	switch {
	case c.LastSeenAt.IsZero():
		lastSeenText = i18n.T("tui.info_last_seen_never")
	case daysSinceLocal(c.LastSeenAt) > 0:
		lastSeenText = fmt.Sprintf(i18n.T("tui.info_last_seen"), daysSinceLocal(c.LastSeenAt), i18n.FormatContactTimestamp(c.LastSeenAt))
	default:
		lastSeenText = fmt.Sprintf(i18n.T("tui.info_last_seen_today"), i18n.FormatContactTimestamp(c.LastSeenAt))
	}
	lastSeenLabel := widget.NewLabel(lastSeenText)
	lastSeenLabel.Wrapping = fyne.TextWrapWord
	// "seen by", independent of "seen" above (same logic as
	// contactDotResources/contactDotText), with the i18n keys shared with the
	// desktop (tui.go: cmdInfo).
	_, _, seenByPeer, seenByPeerAt := st.ContactStatus(pub)
	var seenByPeerText string
	switch {
	case seenByPeer == nil:
		seenByPeerText = i18n.T("tui.info_seen_by_peer_never")
	case !*seenByPeer:
		seenByPeerText = i18n.T("tui.info_seen_by_peer_no_confirmation")
	case daysSinceLocal(seenByPeerAt) > 0:
		seenByPeerText = fmt.Sprintf(i18n.T("tui.info_seen_by_peer_at"), daysSinceLocal(seenByPeerAt), i18n.FormatContactTimestamp(seenByPeerAt))
	default:
		seenByPeerText = fmt.Sprintf(i18n.T("tui.info_seen_by_peer_today"), i18n.FormatContactTimestamp(seenByPeerAt))
	}
	seenByPeerLabel := widget.NewLabel(seenByPeerText)
	seenByPeerLabel.Wrapping = fyne.TextWrapWord
	// The two lines "seen online" / "seen by" in a zero-spacing VBox: the
	// outer VBox (identityBox) puts the standard padding between EVERY pair of
	// lines, which between these two short lines reads as an extra blank line.
	identityItems = append(identityItems, container.New(layout.NewCustomPaddedVBoxLayout(0), lastSeenLabel, seenByPeerLabel))
	identityBox := container.NewVBox(identityItems...)
	identityBox.Hide()

	// "Identity" heads the URI/addr/rel/last connection block above and is a
	// button: a tap collapses or expands identityBox, as the "Commands" button
	// in the Console (console.go). The URI, broken character by character
	// (TextWrapBreak), can fill two screens and hide "Invite" below. The
	// yellow indicator (setAlertIcon) shows the expanded state; the label
	// never changes. It starts COLLAPSED: the content is dense and rarely
	// needed at once, while "Invite" must stay in sight.
	identityExpanded := false
	var identityToggleBtn *widget.Button
	identityToggleBtn = widget.NewButton(wb(st.Win, i18n.T("android.contact_identity_toggle")), func() {
		identityExpanded = !identityExpanded
		if identityExpanded {
			identityBox.Show()
		} else {
			identityBox.Hide()
		}
		setAlertIcon(identityToggleBtn, identityExpanded)
		// Container.Show()/Hide() recompute ONLY themselves, never the parent
		// (same treatment as root.Refresh() in AddRoomTab/RemoveRoomTab, shell.go):
		// without it content (the page VBox) keeps placing "Invite" and the rest
		// by identityBox's height BEFORE the tap.
		content.Refresh()
	})
	setAlertIcon(identityToggleBtn, identityExpanded)

	// Hidden when empty: a widget.Label with empty text still takes a line.
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord
	errLabel.Hide()
	setErr := func(msg string) {
		if msg == "" {
			errLabel.Hide()
			return
		}
		errLabel.SetText(msg)
		errLabel.Show()
	}

	// ── Safety Number ──
	safetyBody := widget.NewLabel("")
	safetyBody.Wrapping = fyne.TextWrapWord
	safetyBody.TextStyle = fyne.TextStyle{Monospace: true}
	// Device fingerprints, compared out of band after the safety number:
	// the safety number alone does not tell the contact from whoever
	// holds its 24 words.
	fingerprintLabel := widget.NewLabel("")
	fingerprintLabel.Wrapping = fyne.TextWrapWord

	introLabel := widget.NewLabel(i18n.T("android.safety_number_intro"))
	introLabel.Wrapping = fyne.TextWrapWord
	// "✓ Verified" replaces the button once marked, so the result shows where
	// the user is looking; trustLabel at the top of the page is updated too
	// (refreshTrust below) but is out of sight once scrolled down into Safety
	// Number.
	verifiedLabel := widget.NewLabel(i18n.T("android.already_verified"))
	verifiedLabel.Importance = widget.SuccessImportance
	var refreshVerifiedState func()
	verifyBtn := widget.NewButton(wb(st.Win, i18n.T("android.mark_verified")), func() {
		if err := security.MarkVerified(context.Background(), st, pub); err != nil {
			setErr(err.Error())
			return
		}
		setErr("")
		if onChanged != nil {
			onChanged()
		}
		reload()
		title.SetText(contactTitle(&c))
		refreshTrust()
		refreshVerifiedState()
	})
	verifyBtnBox := hug(verifyBtn)
	unverifyBtn := widget.NewButton(wb(st.Win, i18n.T("android.unmark_verified")), func() {
		if err := security.MarkUnverified(st, pub); err != nil {
			setErr(err.Error())
			return
		}
		setErr("")
		if onChanged != nil {
			onChanged()
		}
		reload()
		title.SetText(contactTitle(&c))
		refreshTrust()
		refreshVerifiedState()
	})
	unverifyBtnBox := hug(unverifyBtn)
	refreshVerifiedState = func() {
		reload()
		if c.Verified {
			verifyBtnBox.Hide()
			verifiedLabel.Show()
			unverifyBtnBox.Show()
		} else {
			verifyBtnBox.Show()
			verifiedLabel.Hide()
			unverifyBtnBox.Hide()
		}
		// Same treatment as identityToggleBtn/safetyToggleBtn: Hide()/Show() never
		// reach the parent, content would stay laid out by the previous height.
		if content != nil {
			content.Refresh()
		}
	}
	refreshVerifiedState()
	// Same principle as identityBox above: explanation, code and "Verified"
	// button in a single block hidden by default behind a header button
	// (below), so "Rename"/"Delete" stay reachable without scrolling past all
	// this text. The blocks asking for a choice (rootChoiceBox,
	// devChoiceBox below) are ALWAYS visible when active, never hidden by the
	// collapse: a security warning never goes behind an extra tap.
	safetyNormalBox := container.NewVBox(introLabel, safetyBody, fingerprintLabel, verifyBtnBox, verifiedLabel, unverifyBtnBox)
	safetyNormalBox.Hide()

	// New identity keys of the contact waiting for the out-of-band
	// verification: always visible, as devChoiceBox below.
	var rootChoiceBox *fyne.Container
	rootChoiceBtn := widget.NewButton(wb(st.Win, i18n.T("android.root_choice_title")), func() {
		startRootChoice(st, pub, c.DisplayName(), func() {
			if onChanged != nil {
				onChanged()
			}
			st.Nav.Pop()
		})
	})
	rootChoiceBox = container.NewVBox(hug(rootChoiceBtn))
	if len(st.KS.ContactSubstitutions(pub)) == 0 {
		rootChoiceBox.Hide()
	}
	// Devices of the contact to confirm, introduced by none of its
	// devices: the comparison of their fingerprints, always visible.
	devChoiceBtn := widget.NewButton(wb(st.Win, i18n.T("android.dev_choice_title")), func() {
		startContactDeviceChoice(st, pub, c.DisplayName(), func() {
			if onChanged != nil {
				onChanged()
			}
			st.Nav.Pop()
		})
	})
	devChoiceBox := container.NewVBox(hug(devChoiceBtn))
	if len(st.KS.ContactDevicesToConfirm(pub)) == 0 {
		devChoiceBox.Hide()
	}

	var refreshSafety func()

	// Header button of safetyNormalBox, as identityToggleBtn above; starts
	// collapsed.
	safetyExpanded := false
	var safetyToggleBtn *widget.Button

	refreshSafety = func() {
		code, err := security.SafetyCodeFor(st, pub)
		if err != nil {
			setErr(err.Error())
			return
		}
		safetyBody.SetText(code)
		fingerprintLabel.SetText(strings.Join(st.KS.VerifyFingerprintLines(pub, c.DisplayName()), "\n"))
		if safetyExpanded {
			safetyNormalBox.Show()
		} else {
			safetyNormalBox.Hide()
		}
		// Same treatment as identityToggleBtn above, guarded by content !=
		// nil because the very first refreshSafety() (just below) runs BEFORE
		// content exists (built at the end of the function): nothing to
		// refresh then, the page is not on screen yet.
		if content != nil {
			content.Refresh()
		}
	}
	safetyToggleBtn = widget.NewButton(wb(st.Win, i18n.T("android.safety_number_title")), func() {
		safetyExpanded = !safetyExpanded
		setAlertIcon(safetyToggleBtn, safetyExpanded)
		if safetyExpanded {
			safetyNormalBox.Show()
		} else {
			safetyNormalBox.Hide()
		}
		content.Refresh()
	})
	setAlertIcon(safetyToggleBtn, safetyExpanded)
	refreshSafety()

	// ── Invite to a new room ──
	// Same pipeline as inviteSelectedBtn (BuildContacts), through
	// sendGroupInviteToContacts, for a single contact: same behavior
	// (multi-device fan-out, automatic queueing if the contact is not ready
	// yet).
	inviteBtn := widget.NewButton(wb(st.Win, i18n.T("android.invite_send")), func() {
		setErr("")
		sendGroupInviteToContacts(a, st, [][]byte{c.IdentityPub})
	})

	// ── Rename ──
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder(username)
	nameEntry.SetText(c.LocalName)
	renameBtn := widget.NewButton(wb(st.Win, i18n.T("android.rename")), func() {
		localName := nameEntry.Text
		if !st.KS.UpdateContactByPub(pub, func(c *keystore.Contact) { c.LocalName = localName }) {
			return
		}
		cc, _ := st.KS.GetContactByPub(pub)
		if err := st.SaveKS(); err != nil {
			setErr(err.Error())
			return
		}
		setErr("")
		// Title of THIS page too, not only the list below (onChanged), so the new
		// local name shows at once, as verifyBtn above
		// (title.SetText(contactTitle(c)) after Mark verified).
		title.SetText(contactTitle(&cc))
		if onChanged != nil {
			onChanged()
		}
	})

	// ── Delete ──
	delBtn := widget.NewButton(wb(st.Win, i18n.T("android.delete")), func() {
		name := contactNameWithUsername(st, pub)
		left := leaveRoomsHostedBy(st, pub)
		revokeContactRoomAccess(st, pub)
		if err := security.DeleteContact(st, pub); err != nil {
			setErr(err.Error())
			return
		}
		for _, groupID := range left {
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.left_room_host_deleted"), groupID, name))
		}
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.contact_removed"), name))
		if onChanged != nil {
			onChanged()
		}
		st.Nav.Pop()
	})

	// NO Wrapping here: "Local name" is two short words. With Wrapping on, a
	// Label computes and caches its MinSize (width) BEFORE it has a real width,
	// and the cache stays too narrow indefinitely (Label.Refresh() is a no-op
	// until the widget has been measured once). Without Wrapping the result
	// does not depend on when it is asked.
	renameContactTitle := widget.NewLabel(i18n.T("android.rename_contact_title"))

	// Page "⋮" menu BEFORE "<", leftmost.
	content = container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title,
		trustLabel,
		widget.NewSeparator(),
		container.NewCenter(hug(identityToggleBtn)),
		identityBox,
		hug(inviteBtn),
		errLabel,
		widget.NewSeparator(),
		container.NewCenter(hug(safetyToggleBtn)),
		safetyNormalBox,
		rootChoiceBox,
		devChoiceBox,
		widget.NewSeparator(),
		container.NewBorder(nil, nil, renameContactTitle, nil, nameEntry),
		hug(renameBtn),
		widget.NewSeparator(),
		hug(delBtn),
	)
	page = container.NewVScroll(content)
	return page
}

// contactNameWithUsername is the contact pub as shown in Console: its
// local name with the username in brackets, or the username alone.
func contactNameWithUsername(st *appstate.State, pub []byte) string {
	c, ok := st.KS.GetContactByPub(pub)
	if !ok {
		return ""
	}
	if c.LocalName != "" {
		return c.LocalName + " (" + c.Username + ")"
	}
	return c.Username
}

// leaveRoomsHostedBy closes every open room hosted by the contact pub,
// where this device is a member, and returns their GroupIDs: deleting a
// contact first leaves the rooms that live on its server.
func leaveRoomsHostedBy(st *appstate.State, pub []byte) []string {
	key := client.MemberKeyOf(pub)
	var left []string
	for _, room := range st.OpenRooms() {
		if room.HostKey != key || room.HostKey == room.MyKey {
			continue
		}
		left = append(left, room.GroupID)
		closeRoom(st, room)
	}
	return left
}

// contactsPrint summarizes what a row of BuildContacts shows of each
// contact (identity, names, trust level), in address-book order: two
// address books with the same print give the same list.
func contactsPrint(contacts []keystore.Contact) string {
	var b strings.Builder
	for _, c := range contacts {
		fmt.Fprintf(&b, "%x|%s|%s|%d\n", c.IdentityPub, c.Username, c.LocalName, c.TrustLevel())
	}
	return b.String()
}
