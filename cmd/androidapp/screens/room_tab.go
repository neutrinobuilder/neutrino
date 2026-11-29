package screens

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/security"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// chatLineTheme wraps the app's active theme, zeroing only InnerPadding
// and LineSpacing (see tightenLineSpacing in BuildRoomTab). Colors, fonts
// and icons stay those of the real theme (Color/Font/Icon promoted from
// the wrapped fyne.Theme, never reimplemented here).
type chatLineTheme struct {
	fyne.Theme
}

func (t chatLineTheme) Size(name fyne.ThemeSizeName) float32 {
	if name == theme.SizeNameInnerPadding || name == theme.SizeNameLineSpacing {
		return 0
	}
	return t.Theme.Size(name)
}

// BuildRoomTab is the chat UI of a room: messages decrypted and verified
// live through chat.Dispatch (the same logic as handleRoomMsg/parseMessage
// in internal/client/tui/tui.go), member bar, text send.
func BuildRoomTab(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_room"))
	// Member bar with a status dot for each, as renderMemberBar in tui.go: it
	// ALWAYS lists the whole known membership (room.Members, not only who is
	// online now in room.UsersSnapshot()), green for connected, red for not
	// connected, so an invite never accepted stays visible as "not connected".
	//
	// RowWrapLayout (same layout as navRow, shell.go), not a fixed-column
	// grid: a Grid splits the width into EQUAL cells but neither clips nor
	// stretches each cell's content, so a long name would spill over the next
	// member's cell. RowWrapLayout measures each member row at its natural
	// width and wraps when it no longer fits, never overlapping; how many fit
	// per row stays dynamic.
	membersBox := container.New(layout.NewRowWrapLayoutWithCustomPadding(theme.Padding(), theme.Padding()))

	// plainSeg/coloredSeg: inline text runs inside a widget.RichText.
	// "Inline: true" is required (RichTextStyleInline sets it): without it each
	// TextSegment becomes a block of its own and starts a new line. Declared
	// here because refreshMembers also uses them, to color the name in the
	// member grid.
	plainSeg := func(text string) *widget.TextSegment {
		return &widget.TextSegment{Text: text, Style: widget.RichTextStyleInline}
	}
	coloredSeg := func(text string, color fyne.ThemeColorName) *widget.TextSegment {
		style := widget.RichTextStyleInline
		style.ColorName = color
		return &widget.TextSegment{Text: text, Style: style}
	}

	// maxGridMemberNameChars limits the width of the name in the member bar:
	// with RowWrapLayout (above) a long name never overlaps the next one, but
	// without a cut a single very long name would still take a whole row. The
	// REL tag of the message tags gets the same treatment (last 8 characters
	// only); the full name stays one tap away (showRoomMemberInfo).
	const maxGridMemberNameChars = 12
	gridMemberName := func(name string) string {
		r := []rune(name)
		if len(r) <= maxGridMemberNameChars {
			return name
		}
		return string(r[:maxGridMemberNameChars]) + "…"
	}

	var page *fyne.Container
	refreshMembers := func() {
		// The member bar changes height: the page is laid out again so
		// the messages below never overlap it.
		if page != nil {
			defer page.Refresh()
		}
		membersBox.RemoveAll()
		members := room.MembersSnapshot()
		// Hidden when empty: on the desktop TUI the member bar appears only for
		// tab.groupID != "" && groupMembers > 0, never for a room without known
		// membership.
		if len(members) == 0 {
			membersBox.Hide()
			return
		}
		// As renderGroupBar in tui.go: the dot shows ONLY connectivity
		// (green/red), the NAME color carries a second axis, cryptographic trust,
		// not only presence:
		//   • you, connected: cyan (colorNameCyan), the color of your name in
		//     messages, never "verified" with yourself.
		//   • another member, connected, its device known: green
		//     (ColorNameSuccess).
		//   • another member, connected, security code only (no known
		//     device): yellow (ColorNameWarning).
		//   • offline member who left on purpose (room.MemberLeft): gray
		//     (colorNameMeta).
		//   • offline member for any other reason (crash, unannounced
		//     disconnection, never connected): red (ColorNameError).
		for _, mb := range members {
			key := chat.MemberKey(mb)
			isSelf := key == room.MyKey
			isConn := isSelf || room.IsOnline(key)
			dotColor := fyne.ThemeColorName(theme.ColorNameError)
			var nameColor fyne.ThemeColorName
			switch {
			case isConn && isSelf:
				dotColor = theme.ColorNameSuccess
				nameColor = colorNameCyan
			case isConn:
				dotColor = theme.ColorNameSuccess
				if room.MemberDeviceKnown(key) {
					nameColor = theme.ColorNameSuccess
				} else {
					nameColor = theme.ColorNameWarning
				}
			case room.MemberLeft(key):
				nameColor = colorNameMeta
			default:
				nameColor = theme.ColorNameError
			}
			icon := widget.NewIcon(theme.NewColoredResource(theme.MediaRecordIcon(), dotColor))
			nameText := widget.NewRichText(coloredSeg(gridMemberName(memberDisplayName(st, room, key)), nameColor))
			// Dot and name close together (padding 0) and the whole row tappable to
			// show the contact's info. tappableBox, not a widget.Button: a button would
			// recolor the icon by its Importance, losing the independent dot
			// (connectivity) and name (trust) colors, see tappableBox in
			// tappableicon.go.
			mbCopy := mb
			row := container.New(layout.NewCustomPaddedHBoxLayout(0), icon, nameText)
			membersBox.Add(newTappableBox(row, func() { showRoomMemberInfo(st, room, mbCopy) }))
		}
		membersBox.Show()
	}
	membersBox.Hide()

	// Custom zero padding between rows, not container.NewVBox (theme.Padding()
	// between each child): added to each widget's own line spacing, a normal
	// VBox leaves almost a whole empty line between messages.
	linesBox := container.New(layout.NewCustomPaddedVBoxLayout(0))
	scroll := container.NewVScroll(linesBox)

	// chatNameSegments/chatTagSegments build only the HEADER of a message
	// from the current state of *chat.Line, as chatLine.render in tui.go.
	// Pure functions so they can be called twice on the SAME line: at first
	// build and again when the asynchronous signature result or a new ACK
	// arrives. RichText.Segments is only reassigned and Refresh()ed, never
	// rebuilt (rebuilding linesBox would lose the scroll position).
	//
	// Three rows: (1) date/time and name on the same row
	// (chatNameSegments), (2) [DEV/PQC] tags, ACK icon (how many
	// confirmations) and ↩ icon (reply) together (chatTagSegments plus the two
	// tappable icons added by appendLine below: a widget.RichText cannot take
	// a tap per segment), (3) the message text (appendLine below). DEV tag and
	// "no confirmation" mark in gray (colorNameMeta), as chatLine.render on
	// desktop (styleMeta by default, green ONLY for the ACK count once
	// confirmations arrive).
	chatNameSegments := func(line *chat.Line) []widget.RichTextSegment {
		// ALWAYS the real username, never replaced with "you", as chatLine.render
		// on desktop: only the color changes, never the text.
		name := line.Username
		// Cyan for our own name, green for the others, as chatLine.render in
		// tui.go: a scheme inverted from the rest of the TUI, only here.
		nameColor := theme.ColorNameSuccess
		if line.Own {
			nameColor = colorNameCyan
		}
		return []widget.RichTextSegment{
			plainSeg(line.Timestamp + " "),
			coloredSeg(name, nameColor),
		}
	}

	chatTagSegments := func(line *chat.Line) []widget.RichTextSegment {
		var segs []widget.RichTextSegment
		switch line.SigStatus {
		case chat.SigValid:
			// The device that signed, yellow (ColorNameWarning) when it differs
			// from the one the contact last wrote from, as chatLine.render in
			// tui.go; informational, never a rejection.
			devColor := colorNameMeta
			if line.DeviceTagNew {
				devColor = theme.ColorNameWarning
			}
			segs = append(segs, coloredSeg("["+line.DeviceTag+"]", devColor))
		case chat.SigInvalid:
			segs = append(segs, coloredSeg("["+i18n.T("tui.tag_sig_invalid")+"]", theme.ColorNameError))
		case chat.SigPending:
			segs = append(segs, coloredSeg("["+i18n.T("tui.tag_sig_pending")+"]", colorNameMeta))
		case chat.SigOwn:
			segs = append(segs, coloredSeg("["+i18n.T("tui.tag_own")+"]", colorNameMeta))
		default:
			segs = append(segs, coloredSeg("["+i18n.T("tui.tag_no_sig")+"]", colorNameMeta))
		}

		// [PQC], as chatLine.render in tui.go: green when both halves of the
		// hybrid signature hold (own message or valid signature), so every
		// header has the same format.
		pqcColor := theme.ColorNameError
		if line.SigStatus == chat.SigValid || line.SigStatus == chat.SigOwn {
			pqcColor = theme.ColorNameSuccess
		}
		segs = append(segs, coloredSeg(" [PQC]", pqcColor))

		return segs
	}

	// ackTagSegment produces the colored "○"/"✓N" segment. It lives in a
	// SEPARATE tappable widget (ackWidgetFor below), not in the message's
	// RichText: a widget.RichText does not support tapping a single segment,
	// so the tag must be its OWN widget to open the detail of who confirmed.
	// AckedByFor, not line.AckedBy directly: registerAck (chat/roomstate.go)
	// changes that map under linesMu from the network goroutine, concurrently
	// with the user's tap on the UI thread.
	ackTagSegment := func(line *chat.Line) widget.RichTextSegment {
		// No leading space in the text: the gap from "[PQC]" comes from the row's
		// standard padding (tagsRow below); a space here would add to it.
		ackedBy := room.AckedByFor(line.MsgID)
		if len(ackedBy) == 0 {
			return coloredSeg("○", colorNameMeta)
		}
		return coloredSeg(fmt.Sprintf("✓%d", len(ackedBy)), theme.ColorNameSuccess)
	}

	// showMsgAckDetail shows which room members (ourselves excluded) confirmed
	// receipt of line and which did not, as renderMsgAcksDetail in tui.go,
	// reached here by tapping the counter.
	showMsgAckDetail := func(line *chat.Line) {
		ackedBy := room.AckedByFor(line.MsgID)
		var confirmed, pending []string
		for _, mem := range room.MembersSnapshot() {
			key := chat.MemberKey(mem)
			if key == "" || key == room.MyKey {
				continue
			}
			if ackedBy[key] {
				confirmed = append(confirmed, memberDisplayName(st, room, key))
			} else {
				pending = append(pending, memberDisplayName(st, room, key))
			}
		}
		confirmedText := i18n.T("tui.none_label")
		if len(confirmed) > 0 {
			confirmedText = strings.Join(confirmed, ", ")
		}
		pendingText := i18n.T("tui.none_label")
		if len(pending) > 0 {
			pendingText = strings.Join(pending, ", ")
		}
		preview := line.Text
		if r := []rune(preview); len(r) > 40 {
			preview = string(r[:40]) + "…"
		}
		body := i18n.T("android.msg_acks_confirmed_label") + " " + confirmedText +
			"\n\n" + i18n.T("android.msg_acks_pending_label") + " " + pendingText
		showInfo(fmt.Sprintf(i18n.T("android.msg_acks_detail_title"), line.Timestamp, preview), body, st.Win)
	}

	// ackTexts: msgID -> RichText of the ACK tag alone (separate widget, see
	// ackTagSegment above), updated in place when a "msg_ack" arrives (never
	// rebuild linesBox: it would lose the scroll position).
	ackTexts := map[uint64]*widget.RichText{}

	// gseqIndex resolves the preview of an explicit reply: gseq
	// (chat.Line.GSeq) -> last line shown with that number, filled by
	// appendLine as messages arrive. UI-only state (never read by the network
	// goroutine), no mutex needed.
	gseqIndex := map[uint64]*chat.Line{}

	// shown: the widgets of each line on screen, oldest first, so the
	// page drops the same oldest lines the room drops (chat.RoomMaxLines)
	// together with their entries in ackTexts and gseqIndex.
	type shownLine struct {
		line *chat.Line
		objs []fyne.CanvasObject
	}
	var shown []shownLine

	// pendingReply is the explicit reply set by the user (↩ icon on a message,
	// below) for the NEXT send, one-shot: the Android counterpart of
	// /grp-msg N + roomTab.pendingReplyTo in tui.go, reached by tapping the
	// message instead of typing a number.
	var pendingReply struct {
		gseq    uint64
		preview string
	}
	replyLabel := widget.NewLabel("")
	replyLabel.Wrapping = fyne.TextWrapWord
	clearReplyBtn := newTappableIcon(theme.CancelIcon(), nil) // onTap set below, after clearReply is declared
	replyIndicator := container.NewBorder(nil, nil, nil, clearReplyBtn, replyLabel)
	replyIndicator.Hide()
	clearReply := func() {
		pendingReply.gseq = 0
		pendingReply.preview = ""
		replyIndicator.Hide()
	}
	clearReplyBtn.onTap = clearReply
	setReplyTarget := func(l *chat.Line) {
		if l.GSeq == 0 {
			return // server receipt (self-echo) not arrived yet: nothing to reference
		}
		preview := l.Text
		if r := []rune(preview); len(r) > 40 {
			preview = string(r[:40]) + "…"
		}
		pendingReply.gseq = l.GSeq
		pendingReply.preview = l.Username + ": " + preview
		replyLabel.SetText(fmt.Sprintf(i18n.T("tui.reply_target_indicator"), l.GSeq, pendingReply.preview))
		replyIndicator.Show()
	}

	// chatLineTheme zeroes ONLY InnerPadding and LineSpacing for chat lines:
	// widget.RichText has its own inner padding (a short line measures ~35px
	// with the standard InnerPadding, ~19px without), which adds up even in a
	// zero-spacing VBox and leaves empty lines between messages. Applied ONLY
	// to the 3-row block of a message (or the system line), never to buttons
	// or fields elsewhere on the page, which use the same InnerPadding for
	// their tappable area.
	chatTheme := chatLineTheme{Theme: a.Settings().Theme()}
	tightenLineSpacing := func(obj fyne.CanvasObject) fyne.CanvasObject {
		return container.NewThemeOverride(obj, chatTheme)
	}

	appendLine := func(line *chat.Line) {
		var obj fyne.CanvasObject
		if line.System {
			// Gray (colorNameMeta), as styleMeta on desktop, NOT Fyne's native
			// LowImportance, which resolves to a gray too light to read on the
			// Standard theme. colorNameMeta is a gray chosen by hand with enough
			// contrast in both themes (see theme_settings.go), applied through
			// RichText (widget.Label does not take an arbitrary ColorName).
			//
			// "HH:MM • text", the desktop format (styleMeta.Render(l.timestamp +
			// " • " + l.text)): without the time an event log ("online", reconnections,
			// joins and leaves...) loses its timeline. System lines stay on ONE row
			// (no line break after the time): they have no sender or signature, only
			// the event text.
			rt := widget.NewRichText(coloredSeg(line.Timestamp+" • "+line.Text, colorNameMeta))
			rt.Wrapping = fyne.TextWrapWord
			obj = tightenLineSpacing(rt)
		} else {
			if line.GSeq != 0 {
				gseqIndex[line.GSeq] = line
			}
			var topObjs []fyne.CanvasObject
			// Explicit reply: an extra row above the text, always present if
			// ReplyTo != 0 even without a resolved preview (referenced message no
			// longer in the history shown), as chatLine.render in tui.go.
			if line.ReplyTo != 0 {
				key := i18n.T("tui.reply_target_indicator_bare")
				text := fmt.Sprintf(key, line.ReplyTo)
				if orig, ok := gseqIndex[line.ReplyTo]; ok {
					preview := orig.Text
					if r := []rune(preview); len(r) > 40 {
						preview = string(r[:40]) + "…"
					}
					text = fmt.Sprintf(i18n.T("tui.reply_target_indicator"), line.ReplyTo, orig.Username+": "+preview)
				}
				replyRT := widget.NewRichText(coloredSeg(text, colorNameMeta))
				replyRT.Wrapping = fyne.TextWrapWord
				topObjs = append(topObjs, replyRT)
			}
			// Row 1, as the header of chatLine.render on desktop: date/time
			// and name, [DEV/PQC] tags, ACK icon (how many confirmations, if
			// MsgID is known), #N and ↩ icon (reply, if gseq is known). The two
			// icons cannot live inside a RichText: a widget.RichText does not
			// take a tap per segment, so each is its own tappable widget. The
			// pieces sit in a RowWrapLayout: what does not fit on the screen's
			// width goes to the next row as a whole, never drawn over another
			// piece. NO Wrapping on the RichTexts: with Wrapping on,
			// RichText.MinSize() collapses to an almost zero width (16px) and
			// the next pieces would be drawn over its text (same cause and
			// treatment as renameContactTitle, contacts.go).
			nameRT := widget.NewRichText(chatNameSegments(line)...)
			tagsRT := widget.NewRichText(chatTagSegments(line)...)
			tagsRow := []fyne.CanvasObject{nameRT, tagsRT}
			if line.MsgID != 0 {
				// A tap shows which members confirmed receipt (showMsgAckDetail above).
				ackRT := widget.NewRichText(ackTagSegment(line))
				ackTexts[line.MsgID] = ackRT
				l := line
				tagsRow = append(tagsRow, newTappableBox(ackRT, func() { showMsgAckDetail(l) }))
			}
			if line.GSeq != 0 {
				// The room's global sequence number, after the ACK tag as
				// on desktop (" #N", the target of a reply).
				tagsRow = append(tagsRow, widget.NewRichText(coloredSeg(fmt.Sprintf("#%d", line.GSeq), colorNameMeta)))
			}
			if line.GSeq != 0 {
				// Sets this message as the target of the next send (setReplyTarget
				// above): present on every message with a known gseq, not only our own
				// (unlike the ACK tag, meaningful only on our own sends).
				l := line
				tagsRow = append(tagsRow, newTappableIcon(theme.MailReplyIcon(), func() { setReplyTarget(l) }))
			}
			topObjs = append(topObjs, container.New(layout.NewRowWrapLayoutWithCustomPadding(theme.Padding(), 0), tagsRow...))

			// Row 2: the message text, BELOW the header, never on the same
			// row, as on desktop (chatLine.render: header, "\n", then text). Wrapping
			// on: a message longer than the screen continues on more rows below,
			// never cut off.
			textRT := widget.NewRichText(plainSeg(line.Text))
			textRT.Wrapping = fyne.TextWrapWord
			topObjs = append(topObjs, textRT)

			// layout.NewCustomPaddedVBoxLayout(0), not container.NewVBox (which
			// always puts theme.Padding() between children): no vertical space
			// between the rows.
			obj = tightenLineSpacing(container.New(layout.NewCustomPaddedVBoxLayout(0), topObjs...))
		}
		linesBox.Add(obj)
		objs := []fyne.CanvasObject{obj}
		// "Accept" button right below the invite notice line, not in the same HBox
		// as the text: a long text (name, groupID, other members) in an HBox never
		// wraps and would push the button off screen.
		if line.Invite != nil {
			k := *line.Invite
			// acceptWrap is removed after the first tap: otherwise a second tap by
			// mistake would run ConnectRoom again (duplicate connection and knocks to
			// a room already accepted).
			var acceptWrap fyne.CanvasObject
			acceptBtn := widget.NewButton(wb(st.Win, i18n.T("android.accept")), func() {
				acceptInvite(a, st, k)
				linesBox.Remove(acceptWrap)
			})
			acceptWrap = hug(acceptBtn)
			linesBox.Add(acceptWrap)
			objs = append(objs, acceptWrap)
		}
		shown = append(shown, shownLine{line: line, objs: objs})
		if n := len(shown) - chat.RoomMaxLines(); n > 0 {
			for _, old := range shown[:n] {
				for _, o := range old.objs {
					linesBox.Remove(o)
				}
				if old.line.MsgID != 0 {
					delete(ackTexts, old.line.MsgID)
				}
				if old.line.GSeq != 0 && gseqIndex[old.line.GSeq] == old.line {
					delete(gseqIndex, old.line.GSeq)
				}
			}
			clear(shown[:n])
			shown = shown[n:]
		}
		scroll.ScrollToBottom()
	}

	// No "<": every real room is a permanent shell button
	// (appstate.State.AddRoomTab), not a closable Push, and behaves like
	// Contacts/Groups/...; no sub-page to go back from. No page title either:
	// it would repeat the label of the room's permanent button in the shell.
	// Room "⋮" menu: this room's OWN entries FIRST (file and contact card
	// send; /grp-save, /grp-exit; /grp-reinvite, /grp-add-member, see
	// groupmembers.go; /grp-ping, /grp-reconnect, /grp-ban), universalPageItems
	// ALWAYS last, never the application commands (appMenuItems): a page menu
	// holds every command about the page and none of the application
	// commands, with the universal ones at the bottom. A command that needs a
	// parameter (/grp-ban: which member) opens the existing picker, never
	// typed by hand.
	grpMenuBtn := newOverflowMenuButton(st, func() []*fyne.MenuItem {
		items := []*fyne.MenuItem{
			// Touch equivalent of /grp-info: a tap on a member row already shows ONE
			// member's detail (tappableBox above); this entry gives the collective
			// view (all together, one popup).
			fyne.NewMenuItem(i18n.T("android.room_info_title"), func() { showAllRoomMembersInfo(st, room) }),
			fyne.NewMenuItem(i18n.T("android.send_file"), func() { startSendFileFlow(st, room) }),
			fyne.NewMenuItem(i18n.T("android.send_contact_title"), func() {
				st.Nav.Push(func() fyne.CanvasObject { return BuildSendContactCard(a, st, room) })
			}),
			fyne.NewMenuItem(i18n.T("android.reinvite_title"), func() {
				st.Nav.Push(func() fyne.CanvasObject { return BuildReinviteMember(a, st, room) })
			}),
			fyne.NewMenuItem(i18n.T("android.add_member_title"), func() {
				st.Nav.Push(func() fyne.CanvasObject { return BuildAddMember(a, st, room) })
			}),
			fyne.NewMenuItem(i18n.T("android.promote_title"), func() {
				st.Nav.Push(func() fyne.CanvasObject { return BuildPromoteMember(a, st, room) })
			}),
			fyne.NewMenuItem(i18n.T("android.ping_title"), func() { startRoomPing(a, st, room) }),
			fyne.NewMenuItem(i18n.T("android.reconnect_room_title"), func() {
				room.ForceReconnect()
				st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.reconnecting_room"), room.GroupID))
			}),
			fyne.NewMenuItem(i18n.T("android.ban_title"), func() {
				st.Nav.Push(func() fyne.CanvasObject { return BuildBanMember(a, st, room) })
			}),
			fyne.NewMenuItem(i18n.T("android.save_as_group"), func() { saveRoomAsGroup(st, room) }),
			fyne.NewMenuItem(i18n.T("android.leave_room"), func() { confirmLeaveRoom(st, room) }),
		}
		items = append(items, universalPageItems(st)...)
		return items
	})
	topRow := []fyne.CanvasObject{grpMenuBtn}

	// Replays the history already collected (kept in room.Lines even while
	// this screen was not open: the connection lives on its own, see
	// netboot.Start/roomconnect.go) then hooks into future events. NO
	// connection or read starts here: that is up to whoever created the room
	// (once, for its whole life), never this function, which may be called
	// several times for the SAME room (every time the user goes back to it).
	for _, l := range room.SnapshotLines() {
		appendLine(l)
	}
	// Each call above already tried scroll.ScrollToBottom (in appendLine),
	// with no effect: scroll is not in the widget tree with a real size yet
	// (Container.Refresh, called by Navigator.show/Push AFTER this function
	// returns, assigns it), and Scroll.ScrollToBottom relies on Size(), still
	// zero now (internal/widget/scroller.go). Retried from a goroutine after
	// the layout has run.
	go func() {
		time.Sleep(50 * time.Millisecond)
		fyne.DoAndWait(scroll.ScrollToBottom)
	}()
	// First draw of the member bar only now, after the device lookups above
	// are wired: drawn before them, every member would show as having no
	// known device until the next membership change.
	refreshMembers()
	room.SetOnEvent(func(ev chat.Event) {
		fyne.Do(func() {
			// Session closed (/quit, nuke): a late event of a room being
			// torn down; the screen is about to be replaced and the
			// keystore is gone.
			if st.KS == nil {
				return
			}
			if ev.UsersChanged {
				refreshMembers()
			}
			if ev.Line != nil {
				appendLine(ev.Line)
			}
			if ev.AckedLine != nil {
				if rt, ok := ackTexts[ev.AckedLine.MsgID]; ok {
					rt.Segments = []widget.RichTextSegment{ackTagSegment(ev.AckedLine)}
					rt.Refresh()
				}
			}
		})
	})

	input := widget.NewEntry()
	input.SetPlaceHolder(i18n.T("android.room_tab_input_placeholder"))
	// A member in danger: the first message asks first, as sendMessage in
	// tui.go; the notice stays above the messages while it lasts.
	dangerAck := false
	dangerNotice := widget.NewLabel("")
	dangerNotice.Wrapping = fyne.TextWrapWord
	dangerNotice.Importance = widget.DangerImportance
	refreshDanger := func() []string {
		names := roomDangerNames(st, room)
		if len(names) == 0 {
			dangerNotice.Hide()
			return nil
		}
		dangerNotice.SetText(fmt.Sprintf(i18n.T("tui.room_danger_notice"), strings.Join(names, ", ")))
		dangerNotice.Show()
		return names
	}
	var send func()
	send = func() {
		text := strings.TrimSpace(input.Text)
		if text == "" {
			return
		}
		if names := refreshDanger(); len(names) > 0 && !dangerAck {
			n := strings.Join(names, ", ")
			body := widget.NewLabel(fmt.Sprintf(i18n.T("tui.room_danger_confirm"), n, n))
			body.Wrapping = fyne.TextWrapWord
			dialog.NewCustomConfirm(i18n.T("android.room_info_title"), i18n.T("android.room_danger_write"), i18n.T("android.cancel"), body, func(ok bool) {
				if ok {
					dangerAck = true
					send()
				}
			}, st.Win).Show()
			return
		}
		st.TouchActivity()
		input.SetText("")
		if errMsg := roomInputSlashError(text); errMsg != "" {
			st.AppendConsoleError(errMsg)
			return
		}
		// One-shot: the reply set (↩ icon), if any, holds only for THIS send.
		// Captured now, cleared ONLY on success (a send blocked by backpressure or
		// failed keeps the target, the user can just retry).
		replyTo := pendingReply.gseq
		// Message-only field: the room "⋮" menu (grpMenuBtn below) covers every
		// command, never typed by hand.
		go func() {
			queued, waiting, err := room.SendText(room.Ctx, text, replyTo)
			if err != nil {
				// Always in the Console, never in the room: errors go to the Console, not
				// to chat rooms.
				msg := err.Error()
				fyne.Do(func() { st.AppendConsoleError(msg) })
				return
			}
			if waiting {
				// Every slot taken by a message still unconfirmed: the message
				// leaves from the outbox once a self-echo frees a slot.
				fyne.Do(func() { st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.send_queued_backpressure"), room.GroupID)) })
			}
			if queued {
				// No connection: the message waits in the room's outbox and leaves,
				// in order, once the room is back (chat.RoomState.FlushOutbox).
				fyne.Do(func() { st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.send_queued_offline"), room.GroupID)) })
			}
			if replyTo != 0 {
				fyne.Do(clearReply)
			}
		}()
	}
	input.OnSubmitted = func(string) { send() }
	// newTouchActionButton, not widget.NewButton+bordered: a normal
	// widget.Button may miss the first tap while the keyboard is open (Fyne
	// upstream bug #5695), see touchbutton.go.
	sendBtn := newTouchActionButton(i18n.T("android.room_tab_send"), send)
	inputRow := container.NewBorder(nil, nil, nil, container.NewStack(sendBtn, newThemedBorder()), input)
	bottom := container.NewVBox(replyIndicator, inputRow)
	top := container.NewVBox(container.NewHBox(topRow...))
	// The Tor/H.S. status bar is on the "Network" page (network_log.go).
	top.Add(membersBox)
	refreshDanger()
	top.Add(dangerNotice)
	top.Add(widget.NewSeparator())

	page = container.NewBorder(top, bottom, nil, nil, scroll)
	return page
}

// showRoomMemberInfo shows a room member's information, as cmdInfo in
// tui.go for a single member, also for a member not yet saved as a contact
// (safety code derived from mb.IdentityPub, as on desktop).
// Opened by tapping the member row in the bar above the messages (see
// BuildRoomTab, refreshMembers).
func showRoomMemberInfo(st *appstate.State, room *chat.RoomState, mb shared.MemberInfo) {
	lines := roomMemberInfoLines(st, room, mb)
	showInfo(i18n.T("android.info_title"), strings.Join(lines, "\n"), st.Win)
}

// roomMemberInfoLines builds the detail lines of ONE member (device,
// local name, safety code, trust state), shared by showRoomMemberInfo and
// showAllRoomMembersInfo below (collective view), as /grp-info on
// desktop. No identity uri: it fills the screen; a member's uri is copied
// from the Contacts page once the member is a contact.
func roomMemberInfoLines(st *appstate.State, room *chat.RoomState, mb shared.MemberInfo) []string {
	key := chat.MemberKey(mb)
	if key == room.MyKey {
		return []string{fmt.Sprintf(i18n.T("tui.my_info_header"), st.KS.Username)}
	}

	contact, known := st.KS.GetContactByPub(mb.IdentityPub)
	displayName := mb.Username
	if known {
		displayName = contact.DisplayName()
	}
	lines := []string{fmt.Sprintf(i18n.T("tui.contact_info_header"), displayName, mb.Username)}
	if dev, ok := room.MemberDevice(key); ok {
		lines = append(lines, "  dev:   "+dev.ID().String())
	}
	if known && contact.LocalName != "" {
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_local_name"), contact.LocalName))
	}
	if len(mb.IdentityPub) == 32 {
		code := shared.SafetyCode(st.KS.IdentityPubKey(), mb.IdentityPub)
		lines = append(lines, fmt.Sprintf(i18n.T("tui.info_safety_code"), code))
	}
	trustKey := "tui.contacts_group_unknown"
	if known {
		switch contact.TrustLevel() {
		case keystore.TrustDanger:
			trustKey = "tui.contacts_group_danger"
		case keystore.TrustVerifiedIntroduced:
			trustKey = "tui.contacts_group_verified_introduced"
		case keystore.TrustVerified:
			trustKey = "tui.contacts_group_verified"
		case keystore.TrustIntroduced:
			trustKey = "tui.contacts_group_introduced"
		}
	}
	lines = append(lines, fmt.Sprintf(i18n.T("tui.info_trust_status"), i18n.T(trustKey)))
	return lines
}

// showAllRoomMembersInfo shows the information of ALL room members
// (ourselves included) in a single popup, as /grp-info (cmdRoomInfo,
// tui.go), which on desktop shows every member's state and fingerprint at
// once. The member grid above the messages already shows connectivity and
// trust at a glance by color; the detail (device, safety code, trust)
// here avoids opening one member at a time, useful for a collective
// out-of-band check of the safety codes.
func showAllRoomMembersInfo(st *appstate.State, room *chat.RoomState) {
	members := room.MembersSnapshot()
	if len(members) == 0 {
		showInfo(i18n.T("android.room_info_title"), i18n.T("tui.err_whois_no_room"), st.Win)
		return
	}
	blocks := make([]string, 0, len(members))
	for _, mb := range members {
		lines := roomMemberInfoLines(st, room, mb)
		status := i18n.T("android.member_offline")
		if key := chat.MemberKey(mb); key == room.MyKey || room.IsOnline(key) {
			status = i18n.T("android.member_online")
		}
		lines[0] += "  [" + status + "]"
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	showInfo(i18n.T("android.room_info_title"), strings.Join(blocks, "\n\n"), st.Win)
}

// saveRoomAsGroup saves the current room's membership as a group to recall
// later, as cmdSaveGroup in tui.go. The secret is NOT saved (never stored,
// see recallSavedGroup in groups.go): only GroupID and members, generated
// again at every /grp-recall.
func saveRoomAsGroup(st *appstate.State, room *chat.RoomState) {
	if room.GroupID == "" {
		return
	}
	ShowTextPrompt(i18n.T("android.save_as_group_title"), i18n.T("android.save_group_placeholder"), "", st.Win, func(name string) {
		if name == "" {
			return
		}
		roomMembers := room.MembersSnapshot()
		members := make([]keystore.SavedGroupMember, 0, len(roomMembers))
		for _, mb := range roomMembers {
			members = append(members, keystore.SavedGroupMember{Username: mb.Username, IdentityPub: mb.IdentityPub})
		}
		st.KS.AddSavedGroup(keystore.SavedGroup{LocalName: name, GroupID: room.GroupID, Members: members})
		if err := st.SaveKS(); err != nil {
			ShowCopyableError(err, st)
			return
		}
		showInfo(i18n.T("android.save_as_group"), fmt.Sprintf(i18n.T("android.group_saved_msg"), name), st.Win)
	})
}

// confirmLeaveRoom asks for confirmation before leaving the current room,
// as /grp-exit (cmdExit, tui.go). GracefulClose sends the clean close frame
// to the server (the same API as the desktop), then Cancel() stops
// RunWithReconnect and every goroutine tied to the room's context;
// RemoveRoomTab finally removes the button from the shell.
func confirmLeaveRoom(st *appstate.State, room *chat.RoomState) {
	if room.GroupID == "" {
		return
	}
	showConfirm(i18n.T("android.leave_room_title"), i18n.T("android.leave_room_confirm"), func(ok bool) {
		if ok {
			closeRoom(st, room)
		}
	}, st.Win)
}

// closeRoom closes the room's connection and removes its button from the
// shell, with no confirmation popup: also used by promptCloseNoJoinRoom
// (roomconnect.go), where the confirmation came from the "nobody accepted
// the invite" popup.
func closeRoom(st *appstate.State, room *chat.RoomState) {
	if room.Cli != nil {
		room.Cli.GracefulClose()
	}
	if room.Cancel != nil {
		room.Cancel()
	}
	// A promotion in progress lives only inside this *chat.RoomState (never
	// a global cache): when the room closes nothing references it any more.
	st.UnregisterRoom(room.GroupID)
	if st.RemoveRoomTab != nil {
		st.RemoveRoomTab(room.GroupID)
	}
}

// roomInputSlashError returns the Console error for text typed in a
// room's message field that starts with "/", or "" for a chat message.
// Commands live in the room menu, so a slash line is never sent to the
// room: a known command points there, anything else is unknown.
func roomInputSlashError(text string) string {
	if !strings.HasPrefix(text, "/") {
		return ""
	}
	head, _, _ := strings.Cut(text, " ")
	if _, ok := i18n.ResolveCommand(head); ok {
		return fmt.Sprintf(i18n.T("android.err_room_command_menu"), head)
	}
	return fmt.Sprintf(i18n.T("tui.err_unknown_command"), head)
}

// roomDangerNames are the names of the members of room in danger: someone
// else may speak as them (memberEndangered).
func roomDangerNames(st *appstate.State, room *chat.RoomState) []string {
	var names []string
	for _, mb := range room.MembersSnapshot() {
		if len(mb.IdentityPub) != 32 {
			continue
		}
		if memberEndangered(st, room, mb.IdentityPub) {
			names = append(names, mb.Username)
			reportDanger(st, room, mb.IdentityPub)
		} else if room.DangerReported(client.MemberKeyOf(mb.IdentityPub)) {
			names = append(names, mb.Username)
		}
	}
	return names
}

// memberDangerNotice shows the report of another member that member pub,
// not this identity nor one of its contacts, is in danger, as
// applyDangerNotice in the TUI; host: it hosts the room. Reports whether
// the report applies here.
func memberDangerNotice(st *appstate.State, room *chat.RoomState, pub []byte, host bool) bool {
	if bytes.Equal(pub, st.KS.IdentityPubKey()) {
		return false
	}
	if _, ok := st.KS.GetContactByPub(pub); ok {
		return false
	}
	name := room.MemberName(client.MemberKeyOf(pub))
	text := fmt.Sprintf(i18n.T("tui.member_danger_notice"), name, name, name)
	options := []string{i18n.T("tui.self_destroyed_ok"), i18n.T("tui.member_danger_leave")}
	leave := 1
	if host {
		text = fmt.Sprintf(i18n.T("tui.member_danger_host"), name)
		options = []string{i18n.T("tui.member_danger_leave"), i18n.T("tui.member_danger_stay")}
		leave = 0
	}
	fyne.Do(func() {
		choiceDialog(st, room.GroupID, text, options, func(c int) {
			if c == leave {
				closeRoom(st, room)
			}
		}, nil)
	})
	return true
}

// memberEndangered reports whether member pub of room is in danger for
// this device: a contact in danger, or a contact whose device in this
// room (the host's, for the host) is no longer valid, as memberEndangered
// in the TUI.
func memberEndangered(st *appstate.State, room *chat.RoomState, pub []byte) bool {
	if st.KS.ContactInDanger(pub) {
		return true
	}
	if _, ok := st.KS.GetContactByPub(pub); !ok || room.Cli == nil {
		return false
	}
	key := client.MemberKeyOf(pub)
	if key == room.HostKey && room.HostKey != room.MyKey {
		return !room.Cli.HostStillValid()
	}
	dev, ok := room.Cli.LastMemberDevice(key)
	return ok && !st.KS.ValidDeviceOf(pub, dev)
}

// reportDanger reports member pub of room in danger to the other
// members, each on its own device (security.SendMemberDanger).
func reportDanger(st *appstate.State, room *chat.RoomState, pub []byte) {
	room.ReportDanger(pub, client.MemberKeyOf(pub) == room.HostKey, func(toPub []byte, dev keymodel.DevicePub, n shared.DangerNotice) {
		security.SendMemberDanger(st, room.GroupID, toPub, dev, n)
	})
}
