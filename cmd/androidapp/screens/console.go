package screens

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/androidapp/security"
	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// BuildConsole shows the global "Console" log (the tab of the same name on
// the desktop TUI: boot log and errors). st.AppendConsole (called by
// screens/bootstrap.go and every ShowCopyableError) fills the buffer; here
// it is only read and shown. A widget.Label, not an Entry: an Entry is an
// INPUT field (blinking cursor, border, editable look), wrong for a
// read-only log. The explicit "Copy" button copies the whole text.
func BuildConsole(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_console"))
	// RichText, one segment per line: each line keeps its color, as the
	// desktop Console (errors red, contacts online green).
	text := widget.NewRichText()
	text.Wrapping = fyne.TextWrapWord
	scroll := container.NewVScroll(text)
	// Declared here, assigned only at the end: the "Commands" toggle below
	// calls page.Refresh() in its OnTapped. Container.Hide()/Show() never
	// propagate to the parent container (same treatment as root.Refresh() in
	// shell.go and content.Refresh() in contacts.go); without it Border would
	// keep reserving the old height for "bottom".
	var page *fyne.Container

	// Lines are added at the bottom: on opening (and at each new line) the
	// view must show the newest, hence an explicit ScrollToBottom (a VScroll
	// otherwise always starts at offset 0).
	//
	// st.CompactOn(), not a local variable: /pgm-compact on|off (tui.go:
	// cmdCompact/compactChatLines) can also be typed in the Console
	// (dispatchGlobalCommand below), so the state lives in appstate.State,
	// reachable from both, as DebugOn. The source buffer is already []string
	// (not []chatLine with a separate timestamp), so lines are compared on
	// consoleLineContent, which drops the fixed timestamp prefix
	// (shared.TimeLayout, always 19 characters: both boot phase lines and
	// "• event" lines start that way, see AppendConsole/AppendConsoleEvent).
	refresh := func() {
		lines := st.ConsoleStyledLines()
		if st.CompactOn() {
			lines = compactStyledLines(lines)
		}
		text.Segments = consoleSegments(lines)
		text.Refresh()
		scroll.ScrollToBottom()
	}
	refresh()
	st.SetOnConsole(func() { fyne.Do(refresh) })
	// The first ScrollToBottom above has no effect yet: scroll is not in the
	// widget tree with a real size (Container.Refresh, called by
	// Navigator.show AFTER this function returns, assigns it), and
	// Scroll.ScrollToBottom relies on Size(), still zero here
	// (internal/widget/scroller.go). Retried from a goroutine after the layout
	// has run.
	go func() {
		time.Sleep(50 * time.Millisecond)
		fyne.DoAndWait(scroll.ScrollToBottom)
	}()

	copyBtn := widget.NewButton(wb(st.Win, i18n.T("android.copy_error")), func() {
		fyne.CurrentApp().Clipboard().SetContent(text.String())
	})

	// "Compact": /pgm-compact on|off, also typed in the Console
	// (dispatchGlobalCommand below). The label is ALWAYS fixed: the on/off
	// state shows with the yellow indicator INSIDE the button used throughout
	// the app (alertDotIcon/setAlertIcon, shell.go), never by changing the
	// button's text or background.
	var compactBtn *widget.Button
	compactBtn = widget.NewButton(wb(st.Win, i18n.T("android.compact_log")), func() {
		on := !st.CompactOn()
		st.SetCompactEnabled(on)
		setAlertIcon(compactBtn, on)
		refresh()
	})
	setAlertIcon(compactBtn, st.CompactOn())

	// "Debug": /pgm-debug on|off (tui.go: cmdDebug), also typed in the
	// Console. Same treatment as compactBtn above: fixed label, state shown by
	// the yellow indicator. The state is read from st.DebugOn() at build time,
	// so if debug was already on (button or command, even in an earlier visit
	// of this page) the indicator starts lit.
	var debugBtn *widget.Button
	debugBtn = widget.NewButton(wb(st.Win, i18n.T("android.debug_button")), func() {
		on := !st.DebugOn()
		st.SetDebugEnabled(on)
		setAlertIcon(debugBtn, on)
	})
	setAlertIcon(debugBtn, st.DebugOn())

	// List of GLOBAL slash commands (not tied to a room), as the room "⋮" menu
	// (room_tab.go: grpMenuBtn): no text field to type in, a tap on an entry
	// runs the command at once; any parameter (contact, group...) comes from
	// the picker or list opened by dispatchGlobalCommand with an empty
	// argument. client.CommandList() is the only source of the command table
	// (shared with /help and the Linux palette); roomOnlyCommands (below)
	// leaves out entries that make no sense outside an open room, as on Linux.
	var commands []client.PaletteItem
	for _, c := range client.CommandList() {
		if !roomOnlyCommands[c.ID] && !unavailableCommands[c.ID] {
			commands = append(commands, c)
		}
	}
	// Each command is a real widget.Button, built and laid out EXACTLY like
	// "Copy"/"Compact"/"Debug" above (widget.NewButton, hug(bordered(...)),
	// buttonlayout.go) with a visible border. The label is the command only,
	// no description. No vertical space between buttons:
	// layout.NewCustomPaddedVBoxLayout(0) also removes the theme's default gap
	// between VBox children.
	cmdListBox := container.New(layout.NewCustomPaddedVBoxLayout(0))
	var rowHeight float32
	for _, c := range commands {
		cmdText := c.Cmd
		if c.Arg != "" {
			cmdText += " " + c.Arg
		}
		cmd := c
		btn := widget.NewButton(wb(st.Win, cmdText), func() {
			dispatchGlobalCommand(a, st, cmd.Cmd)
		})
		// /sec-nukex is destructive, irreversible and has no confirmation
		// (nukeExpress, nuke.go): red background via Importance.
		if c.ID == client.CmdNukex {
			btn.Importance = widget.DangerImportance
		}
		row := hug(btn)
		if rowHeight == 0 {
			rowHeight = row.MinSize().Height
		}
		cmdListBox.Add(row)
	}
	cmdScroll := container.NewVScroll(cmdListBox)
	// The list shows two more command buttons than the base 220.
	cmdScroll.SetMinSize(fyne.NewSize(0, 220+2*rowHeight))

	// Page "⋮" menu on the left, as on every page.
	menuRow := hug(generalPageMenuButton(st))
	// Separator between the log (the page) and the command list below, the
	// same widget.NewSeparator() as in shell.go between tab bar and page.
	// Copy/Compact/Debug stay ABOVE the separator, tied to the log above them,
	// not to the command list.
	// "Commands" heads the command list below and is a button: a tap
	// collapses or expands cmdScroll (the list of every global command takes
	// fixed vertical room even when not needed). The yellow indicator
	// (setAlertIcon, as compactBtn/debugBtn above) shows the expanded state;
	// the label never changes. It starts COLLAPSED: the log is what must be
	// visible on opening the Console.
	commandsExpanded := false
	cmdScroll.Hide()
	var commandsToggleBtn *widget.Button
	commandsToggleBtn = widget.NewButton(wb(st.Win, i18n.T("android.console_commands_label")), func() {
		commandsExpanded = !commandsExpanded
		if commandsExpanded {
			cmdScroll.Show()
		} else {
			cmdScroll.Hide()
		}
		setAlertIcon(commandsToggleBtn, commandsExpanded)
		page.Refresh()
	})
	setAlertIcon(commandsToggleBtn, commandsExpanded)

	bottom := container.NewVBox(
		container.NewHBox(hug(copyBtn), hug(compactBtn), hug(debugBtn)),
		widget.NewSeparator(),
		container.NewCenter(hug(commandsToggleBtn)),
		cmdScroll,
	)
	page = container.NewBorder(menuRow, bottom, nil, nil, scroll)
	return page
}

// consoleLineContent returns the content of a Console line without the
// leading timestamp (always shared.TimeLayout, 19 fixed characters: both
// boot phase lines [n/3] and "• event"/error lines start that way, see
// AppendConsole/AppendConsoleEvent), to compare two lines regardless of
// when they happened, the criterion of compactConsoleLines below.
func consoleLineContent(line string) string {
	if len(line) <= len(shared.TimeLayout) {
		return line
	}
	return line[len(shared.TimeLayout):]
}

// compactConsoleLines collapses runs of consecutive lines with the same
// content (timestamp ignored), keeping only the LAST occurrence of each
// run, as compactChatLines in tui.go; used by the "Compact" button above
// (a periodic event, e.g. the probe every minute, produces dozens of lines
// identical except for the time). It never changes the source buffer: it
// always returns a new slice.
// compactStyledLines is compactConsoleLines keeping each line's color.
func compactStyledLines(lines []appstate.ConsoleLine) []appstate.ConsoleLine {
	out := make([]appstate.ConsoleLine, 0, len(lines))
	for i, line := range lines {
		if i+1 < len(lines) && consoleLineContent(lines[i+1].Text) == consoleLineContent(line.Text) {
			continue
		}
		out = append(out, line)
	}
	return out
}

// consoleSegments renders the Console lines, one paragraph each, in the
// theme color of their tone.
func consoleSegments(lines []appstate.ConsoleLine) []widget.RichTextSegment {
	segs := make([]widget.RichTextSegment, 0, len(lines))
	for _, l := range lines {
		style := widget.RichTextStyleParagraph
		switch l.Tone {
		case appstate.ToneError:
			style.ColorName = theme.ColorNameError
		case appstate.ToneOK:
			style.ColorName = theme.ColorNameSuccess
		}
		segs = append(segs, &widget.TextSegment{Text: l.Text, Style: style})
	}
	return segs
}

func compactConsoleLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for i, line := range lines {
		if i+1 < len(lines) && consoleLineContent(lines[i+1]) == consoleLineContent(line) {
			continue
		}
		out = append(out, line)
	}
	return out
}

// roomOnlyCommands are the commands that only make sense inside an open
// room, as in the desktop TUI. They are left out of the Console command
// list, and dispatchGlobalCommand answers them with an explicit "room
// only" error; inside a room the same actions are on the room screen.
var roomOnlyCommands = map[i18n.CmdID]bool{
	client.CmdClose:       true,
	client.CmdSendContact: true,
	client.CmdSendFile:    true,
	client.CmdPing:        true,
	client.CmdReinvite:    true,
	client.CmdAddMember:   true,
	client.CmdSaveGroup:   true,
	client.CmdSave:        true,
	client.CmdIgnore:      true,
	client.CmdReconnect:   true,
	client.CmdBan:         true,
	// CmdMsgAcks: confirmations of one of our messages in the current
	// room; inside a room, shown by tapping that message.
	client.CmdMsgAcks: true,
	// CmdPromote: promotes a member of the current room that is not a
	// contact to a contact; inside a room, in the room menu.
	client.CmdPromote: true,
	// CmdRoomInfo: the current room's members; inside a room, in the room
	// menu.
	client.CmdRoomInfo: true,
	// CmdMsg: the reply target of the next message; inside a room, the ↩
	// icon of each message.
	client.CmdMsg: true,
}

// unavailableCommands have no Android equivalent: they are left out of
// the Console command list, and dispatchGlobalCommand answers them as not
// implemented.
var unavailableCommands = map[i18n.CmdID]bool{
	// CmdConsoleExport: the desktop writes the Console to a text file;
	// here the Console's "Copy" button copies it whole.
	client.CmdConsoleExport: true,
}

// dispatchGlobalCommand runs a command tapped in the Console command list.
// Any argument is ignored: each command opens the same screen or action
// reachable from a button or menu, whose picker or list asks for the
// argument; a command with no Android equivalent says so explicitly.
func dispatchGlobalCommand(a fyne.App, st *appstate.State, text string) {
	st.TouchActivity()
	head, rest, _ := strings.Cut(text, " ")
	rest = strings.TrimSpace(rest)
	id, ok := i18n.ResolveCommand(head)
	if !ok {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_unknown_command"), head))
		return
	}
	if roomOnlyCommands[id] {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("android.err_command_room_only"), head))
		return
	}
	if !st.Connected() && client.NeedsNetwork(id) {
		st.AppendConsoleError(i18n.T("tui.err_not_connected"))
		return
	}
	replace := func(build func(fyne.App, *appstate.State) fyne.CanvasObject) {
		st.Nav.Replace(func() fyne.CanvasObject { return build(a, st) })
	}
	push := func(build func(fyne.App, *appstate.State) fyne.CanvasObject) {
		st.Nav.Push(func() fyne.CanvasObject { return build(a, st) })
	}
	switch id {
	case client.CmdNetConnect:
		switch {
		case st.Connected():
			st.AppendConsoleError(i18n.T("tui.err_already_connected"))
		case st.ConnectingPage != nil:
			st.AppendConsoleError(i18n.T("tui.err_connecting"))
		default:
			st.NavigateTab("network")
			replace(BuildPreConnect)
		}
	case client.CmdNetDisconnect:
		disconnect(a, st)
	case client.CmdHelp:
		push(BuildCommandsHelp)
	case client.CmdInfo:
		// As the TUI picker of /cnt-info: "self" on top, then the contacts;
		// text only, never BuildShare (the QR code is /cnt-show-qr).
		showContactPickerPopup(st, head, func(c keystore.Contact) { showContactInfo(st, c) }, func() { showSelfInfo(st) })
	case client.CmdHealth:
		go runHealthCheck(st)
	case client.CmdDebug:
		runDebugCommand(st, rest)
	case client.CmdCompact:
		runCompactCommand(st, rest)
	case client.CmdAddContact:
		// st.NavigateTab BEFORE changing page: the highlighting of the shell
		// button lives only in the setActive closure of shell.go, never reached by
		// a navigation started here (Nav.Replace does not go through it), see
		// State.NavigateTab.
		st.NavigateTab("contacts")
		replace(BuildContacts)
	case client.CmdInvite:
		// Go to Contacts instead of the single-choice popup below: on Linux
		// /grp-invite accepts several usernames at once (client.CmdInvite,
		// "<user1> [user2…]"), and the multi-recipient equivalent is the multiple
		// selection with "Invite selected" in BuildContacts (inviteSelectedBtn),
		// not the single-choice picker of buildContactDetail.
		st.NavigateTab("contacts")
		replace(BuildContacts)
	case client.CmdDelContact, client.CmdEdit,
		client.CmdSafety, client.CmdVerifySafety, client.CmdUnverifySafety:
		// Contact picker popup instead of navigating to the whole Contacts page:
		// commands needing a parameter open a popup to choose it. The choice leads
		// to the contact's detail page (buildContactDetail, contacts.go), where
		// the action itself (Delete, Rename, Safety Number, Mark verified) is
		// already present, one tap away, so the logic is reused rather than
		// duplicated for each of the four commands. CmdAddContact and CmdInvite
		// are handled above: CmdAddContact has no EXISTING contact to choose,
		// CmdInvite needs multiple selection; both go to the Contacts page itself.
		showContactPickerPopup(st, head, func(c keystore.Contact) {
			st.NavigateTab("contacts")
			pub := c.IdentityPub
			st.Nav.Push(func() fyne.CanvasObject { return buildContactDetail(a, st, pub, nil) })
		}, nil)
	case client.CmdReadQR:
		// Self-contained flow (choose the source, then confirm): it opens at once
		// the same dialog as the "Read QR code" button in Contacts.
		showQrSourceDialog(st, func(uri string) {
			addContactFromURI(st, uri, func() {})
		})
	case client.CmdActive:
		// Direct action, not navigation: on Linux /cnt-active is fire-and-forget
		// (cmdActive), no parameter or confirmation.
		// security.ByHand: no contacts, a cycle already running, the
		// outcome, all in the Console as on desktop.
		security.ByHand(st.Ctx, st)
	case client.CmdPasswd:
		showPasswordChoice(a, st)
	case client.CmdDelGroup, client.CmdRecall:
		// Same as the contact popup above: choose the group in a popup instead of
		// navigating to the whole Saved groups page. The choice leads to the
		// group's detail page (buildSavedGroupDetail, groups.go), where "Recall"
		// and "Delete" are both present, one tap away.
		showGroupPickerPopup(st, head, func(g keystore.SavedGroup) {
			st.NavigateTab("groups")
			st.Nav.Push(func() fyne.CanvasObject { return buildSavedGroupDetail(a, st, g, nil) })
		})
	case client.CmdShowQR:
		push(ShowIdentityQR)
	case client.CmdInfoApp:
		showHelpDialog(i18n.T("android.info_title"), appInfoBody(), st.Win)
	case client.CmdNukex:
		// No confirmation, immediate: see the comment on nukeExpress (nuke.go). It
		// is the "about to be seized" variant of /sec-nukex, not the secure nuke
		// (BuildNuke, reachable from Settings > Secure erasure).
		NukeExpress(a, st, keystore.SelfReasonCommand)
	case client.CmdBackup:
		push(BuildBackup)
	case client.CmdIndoorSync, client.CmdDeviceLabel:
		// The sync window and the device name live on the devices page,
		// with their own fields and progress.
		push(BuildDevices)
	case client.CmdNetShowCard:
		startNetShowCard(a, st)
	case client.CmdNetAddDevice:
		startNetAddDevice(st)
	case client.CmdNetLeave:
		startNetLeave(st)
	case client.CmdRotateKey:
		confirmRotateKey(st)
	case client.CmdDevices:
		showDevicesList(st)
	case client.CmdNetTorRestart:
		// Direct action as on desktop: start, outcome and errors in the
		// Console (security.RestartNetwork).
		go security.RestartNetwork(st.Ctx, st) //nolint:errcheck
	case client.CmdRemoteNuke:
		startRemoteNuke(st)
	case client.CmdAlertDone:
		startAlertDone(st)
	case client.CmdDeviceConfirm:
		startDeviceConfirm(st)
	case client.CmdDeviceRemove:
		startDeviceRemove(st)
	case client.CmdDeviceCosign:
		startDeviceCosign(st)
	case client.CmdDeviceDetach:
		startDetach(st)
	case client.CmdLock:
		st.Lock()
	case client.CmdLockPIN:
		st.Nav.Push(func() fyne.CanvasObject { return BuildLockSetup(a, st) })
	case client.CmdLockTimeout:
		raw := strings.TrimSpace(rest)
		if raw == "" {
			st.AppendConsoleErrorNeutral(fmt.Sprintf(i18n.T("tui.err_usage_lock_timeout"), head))
			return
		}
		if raw == "0" {
			raw = "0s"
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			st.AppendConsoleErrorNeutral(i18n.T("tui.err_lock_timeout_invalid"))
			return
		}
		next := st.Config
		next.InterfaceLockTimeout = config.FormatDuration(d)
		if err := netboot.SaveSettings(st, next); err != nil {
			st.AppendConsoleError(err.Error())
			return
		}
		if d == 0 {
			st.AppendConsoleEventNeutral(i18n.T("tui.lock_timeout_disabled"))
			return
		}
		st.AppendConsoleEventNeutral(fmt.Sprintf(i18n.T("tui.lock_timeout_set"), config.FormatDuration(d)))
	case client.CmdNukeTimeout:
		raw := strings.TrimSpace(rest)
		if raw == "" {
			st.AppendConsoleErrorNeutral(fmt.Sprintf(i18n.T("tui.err_usage_lock_timeout"), head))
			return
		}
		if raw == "0" {
			raw = "0s"
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			st.AppendConsoleErrorNeutral(i18n.T("tui.err_lock_timeout_invalid"))
			return
		}
		next := st.Config
		next.TimeNukeTimeout = config.FormatDuration(d)
		if err := netboot.SaveSettings(st, next); err != nil {
			st.AppendConsoleError(err.Error())
			return
		}
		if d == 0 {
			st.AppendConsoleEventNeutral(i18n.T("tui.nuke_timeout_disabled"))
			return
		}
		st.AppendConsoleEventNeutral(fmt.Sprintf(i18n.T("tui.nuke_timeout_set"), config.FormatDuration(d)))
	case client.CmdCfgSettings:
		push(BuildAdvancedSettings)
	case client.CmdCfgReset:
		// Settings holds the reset of language, network and theme, and
		// leads to Advanced settings with the reset of every parameter.
		push(BuildAppSettings)
	case client.CmdClearAll:
		// The secure erasure of every file of the app, with the typed
		// confirmation, as /sec-clear-all on desktop.
		push(BuildNuke)
	case client.CmdDelLocalIdentity:
		push(BuildDeleteIdentity)
	case client.CmdQuit:
		confirmQuit(a, st)
	default:
		st.AppendConsoleError(fmt.Sprintf(i18n.T("android.err_command_not_implemented"), head))
	}
}

// showContactPickerPopup shows a real popup (dialog.NewCustom, not a
// navigation page) with a button for each saved contact, to choose the
// parameter of the Console commands acting on ONE existing contact
// (CmdDelContact/CmdEdit/CmdInvite/CmdSafety/CmdVerifySafety/
// CmdUnverifySafety). Same pattern as showQrSourceDialog (qrread.go) and
// the scrollable content of showConfirm/showInfo (helpdialog.go,
// SetMinSize on a Scroll so many contacts do not overflow the popup).
// onPick gets the keystore.Contact already resolved (by IdentityPub, the
// row's internal key, never resolved again by Username): two contacts may
// share the same Username.
//
// onSelf, when not nil, adds the "self" entry on top (/cnt-info), shown
// even with no contacts.
func showContactPickerPopup(st *appstate.State, title string, onPick func(c keystore.Contact), onSelf func()) {
	// LiveContacts() instead of st.KS.Contacts directly: the slice may be
	// replaced concurrently.
	contacts := st.LiveContacts()
	if len(contacts) == 0 && onSelf == nil {
		showInfo(title, i18n.T("android.err_no_contacts"), st.Win)
		return
	}
	var d dialog.Dialog
	list := container.NewVBox()
	if onSelf != nil {
		list.Add(hug(widget.NewButton(wb(st.Win, client.InfoSelf), func() {
			d.Hide()
			onSelf()
		})))
	}
	for _, c := range contacts {
		contact := c
		btn := widget.NewButton(wb(st.Win, localNamePlaceholder(contact)+" ("+truncUsername(contact.Username)+")"), func() {
			d.Hide()
			onPick(contact)
		})
		list.Add(hug(btn))
	}
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d = dialog.NewCustom(title, i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}

// showGroupPickerPopup is the showContactPickerPopup equivalent for saved
// groups, to choose the parameter of CmdDelGroup/CmdRecall.
func showGroupPickerPopup(st *appstate.State, title string, onPick func(g keystore.SavedGroup)) {
	saved := st.KS.SavedGroupsSnapshot()
	if len(saved) == 0 {
		showInfo(title, i18n.T("android.err_no_saved_groups"), st.Win)
		return
	}
	var d dialog.Dialog
	list := container.NewVBox()
	for _, g := range saved {
		group := g
		label := g.LocalName + " (" + fmt.Sprintf(i18n.T("tui.members_count"), len(g.Members)) + ")"
		btn := widget.NewButton(wb(st.Win, label), func() {
			d.Hide()
			onPick(group)
		})
		list.Add(hug(btn))
	}
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d = dialog.NewCustom(title, i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}

// showSelfInfo shows our own identity in a TEXT-only popup, NEVER a QR
// code (that is /cnt-show-qr, screens/share.go: BuildShare). As the "self"
// branch of cmdInfo in tui.go.
func showSelfInfo(st *appstate.State) {
	uri := client.IdentityURI(st.KS.Username, st.KS.CardOf(nil))
	lines := client.SelfInfoLines(st.KS.Username, uri, st.MyAddr)
	showInfoWithURICopy(i18n.T("android.info_title"), strings.Join(lines, "\n"), uri, st.Win)
}

// showContactInfo shows a contact's /cnt-info popup, the same lines as the
// TUI (client.ContactInfoLines) with the URI copy.
func showContactInfo(st *appstate.State, c keystore.Contact) {
	uri := client.IdentityURI(c.Username, st.KS.CardOf(c.IdentityPub))
	info := client.InfoContact{
		DisplayName:     c.DisplayName(),
		Username:        c.Username,
		URI:             uri,
		LocalName:       c.LocalName,
		IdentityPub:     c.IdentityPub,
		IntroducedBy:    c.IntroducedBy,
		IntroducedByPub: c.IntroducedByPub,
		Verified:        c.Verified,
		TrustTag:        client.TrustTag(c.TrustLevel() == keystore.TrustDanger, c.Verified, c.IntroducedBy),
		LastSeenAt:      c.LastSeenAt,
	}
	if len(c.IdentityPub) == ed25519.PublicKeySize {
		info.Addr = st.AddressFromPub(ed25519.PublicKey(c.IdentityPub))
	}
	if len(c.IntroducedByPub) == ed25519.PublicKeySize {
		if ic, ok := st.KS.GetContactByPub(c.IntroducedByPub); ok {
			info.IntroducerName = ic.DisplayName()
		}
	}
	if _, _, seen, seenAt := st.ContactStatus(c.IdentityPub); seen != nil {
		info.SeenByPeer = seen
		info.SeenByPeerAt = seenAt
	}
	lines := client.ContactInfoLines(info, st.KS.IdentityPubKey())
	showInfoWithURICopy(i18n.T("android.info_title"), strings.Join(lines, "\n"), uri, st.Win)
}

// daysSinceLocal mirrors the desktop daysSince: calendar days (not hours)
// elapsed since t, comparing local dates only; 0 if today.
func daysSinceLocal(t time.Time) int {
	if t.IsZero() {
		return 0
	}
	now := time.Now().Local()
	t = t.Local()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, now.Location())
	diff := int(today.Sub(day).Hours() / 24)
	if diff < 0 {
		return 0
	}
	return diff
}

// runHealthCheck runs /grp-health, as cmdHealth in tui.go: a local GET on
// /health, raw body shown in the Console. The caller runs it with "go": an
// HTTP request, even to 127.0.0.1, must never block Fyne's UI thread.
func runHealthCheck(st *appstate.State) {
	httpCli := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpCli.Get(fmt.Sprintf("http://%s:%d/health", st.LocalHost, st.LocalPort))
	if err != nil {
		st.AppendConsoleError("health: " + err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	st.AppendConsoleEvent("health: " + strings.TrimSpace(string(body)))
}

// runDebugCommand runs /pgm-debug on|off, as cmdDebug in tui.go, on the
// same state as the "Debug" button (st.SetDebugEnabled): both entry points
// stay consistent.
func runDebugCommand(st *appstate.State, arg string) {
	switch arg {
	case "on":
		st.SetDebugEnabled(true)
		st.AppendConsoleEventNeutral(i18n.T("tui.debug_on"))
	case "off":
		st.SetDebugEnabled(false)
		st.AppendConsoleEventNeutral(i18n.T("tui.debug_off"))
	case "":
		status := i18n.T("tui.status_off")
		if st.DebugOn() {
			status = i18n.T("tui.status_on")
		}
		st.AppendConsoleEventNeutral(fmt.Sprintf(i18n.T("tui.debug_status"), status))
	default:
		st.AppendConsoleErrorNeutral(i18n.T("tui.err_usage_debug"))
	}
}

// runCompactCommand runs /pgm-compact on|off, as cmdCompact in tui.go, on
// the same state as the "Compact" button (st.SetCompactEnabled).
func runCompactCommand(st *appstate.State, arg string) {
	switch arg {
	case "on":
		st.SetCompactEnabled(true)
		st.AppendConsoleEventNeutral(i18n.T("tui.compact_on"))
	case "off":
		st.SetCompactEnabled(false)
		st.AppendConsoleEventNeutral(i18n.T("tui.compact_off"))
	case "":
		status := i18n.T("tui.status_off")
		if st.CompactOn() {
			status = i18n.T("tui.status_on")
		}
		st.AppendConsoleEventNeutral(fmt.Sprintf(i18n.T("tui.compact_status"), status))
	default:
		st.AppendConsoleErrorNeutral(i18n.T("tui.err_usage_compact"))
	}
}
