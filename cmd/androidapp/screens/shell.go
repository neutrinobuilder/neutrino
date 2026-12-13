package screens

import (
	"fmt"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// DefaultWindowSize is the initial window size (main.go, w.Resize),
// exported because it is used outside this package.
var DefaultWindowSize = fyne.NewSize(360, 480)

// dotIcon is an indicator dot (unread, Tor status, files to save) in the
// current theme's color name, INSIDE the button itself next to the label
// (widget.Button.Icon + IconPlacement: ButtonIconLeadingText, BEFORE the
// text, as on Linux). A fyne.StaticResource (raw SVG) built for that
// color, NEVER a fyne.ThemedResource (theme.NewThemedResource and the
// like): the button renderer recolors the icon only if it implements
// fyne.ThemedResource (widget/button.go: applyTheme, "if thRes, ok :=
// icon.(fyne.ThemedResource); ok"), so the dot keeps its color whatever
// the button's Importance (High included, the "active tab" case). The
// color comes from the theme at each call, so the light theme's darker
// yellow reaches the dots too; the shell's one-second refresh picks up a
// theme change. r="7" (not 12, the maximum radius touching the edges of
// the 24×24 viewBox) keeps the dot small inside the tabs. The button's
// icon box (theme.SizeNameInlineIcon, fixed for ALL buttons of the app)
// stays the same; only the circle drawn INSIDE it is smaller, with more
// transparent margin, so the button's size and spacing do not change
// (theme.SizeNameInlineIcon is global and would also change the "⋮" menu
// button).
func dotIcon(name fyne.ThemeColorName) fyne.Resource {
	r, g, b, _ := theme.Color(name).RGBA()
	hex := fmt.Sprintf("#%02x%02x%02x", r>>8, g>>8, b>>8)
	if res, ok := dotIcons.Load(hex); ok {
		return res.(fyne.Resource)
	}
	res := fyne.NewStaticResource("dot_"+hex[1:]+".svg",
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="7" fill="`+hex+`"/></svg>`))
	dotIcons.Store(hex, res)
	return res
}

// dotIcons caches dotIcon's resources by color.
var dotIcons sync.Map

// alertDotIcon is the "unread" indicator (Console, rooms), the theme's
// warning yellow; netDotRed/netDotYellow/netDotGreen are the Tor status
// indicator (Icon INSIDE the "Network" button), the yellow the same as
// alertDotIcon (same "warning" meaning: circuits up but no incoming
// connection ever succeeded).
func alertDotIcon() fyne.Resource { return dotIcon(theme.ColorNameWarning) }
func netDotRed() fyne.Resource    { return dotIcon(theme.ColorNameError) }
func netDotYellow() fyne.Resource { return alertDotIcon() }
func netDotGreen() fyne.Resource  { return dotIcon(theme.ColorNameSuccess) }

// setButtonIcon sets (or removes, with res nil) the icon INSIDE a button,
// always as a prefix of the label (ButtonIconLeadingText), as on the
// desktop TUI where the indicator is always a prefix (tui.go:
// renderTabLabel, "unreadDot + styleTab.Render(tab.name)"). IconPlacement
// is set again at every call (not only at creation): Button.Icon = nil
// also resets IconPlacement to zero in some versions of the internal
// renderer.
func setButtonIcon(btn *widget.Button, res fyne.Resource) {
	btn.IconPlacement = widget.ButtonIconLeadingText
	btn.Icon = res
	btn.Refresh()
}

// setAlertIcon turns a button's "unread" indicator on or off; the caller
// decides when (e.g. appstate.State.RoomAlert/ConsoleAlert).
func setAlertIcon(btn *widget.Button, on bool) {
	if on {
		setButtonIcon(btn, alertDotIcon())
	} else {
		setButtonIcon(btn, nil)
	}
}

// BuildShell is the main screen right after wizard and unlock, connected
// or not (enterShell): the
// "Neutrino" header and an ALWAYS VISIBLE button bar (navRow,
// layout.RowWrapLayout, not an HBox: an HBox never wraps; RowWrapLayout
// packs the buttons from the left with a fixed gap and moves to a new row
// only when the next one does not fit, so it always stays on screen), with
// an outlet below: a container holding the active page (Console,
// Contacts, ...), wired to st.Nav (appstate.Navigator.SetOutlet) so that
// Push/Replace/Pop from any screen change ONLY that part, never header and
// buttons. "Console" is the page open at boot.
//
// The caller (enterShell, screens/bootstrap.go) installs root and sets
// st.Nav.SetOutlet(outlet) ONCE, then uses st.Nav normally.
func BuildShell(a fyne.App, st *appstate.State) (root fyne.CanvasObject, outlet *fyne.Container) {
	// Version and build are not in the header: the "⋮" menu has an "Info"
	// entry (BuildAppInfo, version.Full()).
	headerText := "Neutrino"
	// BuildShell is reached only after wizard and unlock, so st.KS
	// is the unlocked identity (nil only in theory, defensive). The active
	// identity is shown next to the app name, useful with several profiles.
	if st.KS != nil && st.KS.Username != "" {
		headerText += " - " + st.KS.Username
	}
	header := widget.NewLabel(headerText)
	header.Wrapping = fyne.TextWrapWord
	header.TextStyle = fyne.TextStyle{Bold: true}
	// "⋮" menu (global commands, see menu.go) BEFORE the label. Not part of
	// "buttons"/setActive below: it is not a navigation destination, only a
	// popup trigger.
	menuBtn := BuildOverflowMenu(a, st)
	headerRow := container.NewBorder(nil, nil, menuBtn, nil, header)

	// Queued popup for incoming room invites: a popup in the foreground,
	// independent of the active page, one at a time if several arrive close
	// together. st.AddPendingKnock/SetOnKnock/TakePendingKnocks
	// (appstate/state.go) are the real-time source (netboot.Start fills them
	// for every real invite). The queue itself (inviteQueue/inviteShowing)
	// lives in appstate.State (see showNextQueuedInvite in inviteinbox.go,
	// the only function driving the queue).
	st.SetOnKnock(func() {
		fyne.Do(func() {
			st.EnqueueInvites(st.TakePendingKnocks())
			showNextQueuedInvite(a, st)
		})
	})

	contactsBtn := widget.NewButton(wb(st.Win, i18n.T("android.contacts_title")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildContacts(a, st) })
	})
	groupsBtn := widget.NewButton(wb(st.Win, i18n.T("android.groups_title")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildGroups(a, st) })
	})
	consoleBtn := widget.NewButton(wb(st.Win, i18n.T("android.console_title")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildConsole(a, st) })
	})
	// Transport network name and indicator, the equivalent of the "Tor: ●/✗"
	// bar of the desktop TUI (tui.go: tor_out_active/tor_no_circuit).
	netName := netLabel(st)
	// Three states, as torStatusDot on desktop (tui.go: "● green = out+in
	// active, ● yellow = out only, ● red = no circuit"): yellow when circuits
	// are up but no incoming knock was ever received (st.TorIn()).
	// st.TorOut(), not Transport.HasCircuits() read on the spot: that is an
	// instant snapshot of the control port (possible intermittent false reds,
	// see State.torOut), while TorOut() is kept up in the background with
	// retries by security.RunTorHealthLoop.
	torIconResource := func() fyne.Resource {
		switch {
		case !st.TorOut():
			return netDotRed()
		case !st.TorIn():
			return netDotYellow()
		default:
			return netDotGreen()
		}
	}
	networkBtn := widget.NewButton(netName, func() {
		st.Nav.Replace(func() fyne.CanvasObject { return networkPage(a, st) })
	})
	setButtonIcon(networkBtn, torIconResource())
	// refreshTabAlerts turns the indicator INSIDE each button (setAlertIcon,
	// above) on or off from the "unread" flags,
	// appstate.State.ConsoleAlert/RoomAlert, as model.tab.hasError/unread in
	// tui.go. Assigned further down (it needs buttons/activeBtn, not yet
	// declared here), declared now because the Tor indicator ticker below
	// calls it at every round instead of running its own.
	var refreshTabAlerts func()
	// BuildShell is called ONCE for the whole session (unlike the other
	// pages, rebuilt at every tap, see Nav.Replace above): without its own
	// periodic refresh this indicator would stay at the state of that single
	// moment, even if Tor circuits drop later. No leak: this goroutine starts
	// once by construction.
	go func() {
		// 1s: the indicator follows out/in/H.S. without a noticeable delay. There
		// is no second slot for an event callback here (SetOnTorIn has a single
		// subscriber at a time, the Network page when on screen), and a tight poll
		// gives the same perceived result. The computation (two field reads, no
		// I/O) is negligible at this rate; the same poll serves the Console and
		// room indicators, which change rarely.
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-st.Ctx.Done():
				return
			case <-t.C:
				res := torIconResource()
				fyne.Do(func() {
					if l := netLabel(st); networkBtn.Text != l {
						networkBtn.SetText(l)
					}
					setButtonIcon(networkBtn, res)
					refreshTabAlerts()
				})
			}
		}
	}()
	filesBtn := widget.NewButton(wb(st.Win, i18n.T("android.files_title")), func() {
		st.Nav.Replace(func() fyne.CanvasObject { return BuildFiles(a, st) })
	})

	// Highlight the button of the active page (HighImportance = the theme's
	// accent color): without a persistent tab bar as on desktop there would be
	// no way to tell at a glance which page is shown below. Each button calls
	// setActive(itself) BEFORE its own action (Push/Replace), by wrapping
	// OnTapped instead of duplicating the list here. tabName also updates
	// appstate.State.ActiveTab (for the "do not light the indicator if I am
	// already looking" checks) and, for the Console, clears its own indicator
	// at once.
	buttons := []*widget.Button{consoleBtn, networkBtn, contactsBtn, groupsBtn, filesBtn}
	var activeBtn *widget.Button
	// roomBtnsByID is declared here (not further down with roomRows/
	// AddRoomTab/RemoveRoomTab) because refreshTabAlerts below reads it in a
	// loop: a Go identifier must be in scope BEFORE the place that references
	// it, even inside a closure.
	roomBtnsByID := map[string]*widget.Button{}
	setActive := func(active *widget.Button, tabName string) {
		activeBtn = active
		for _, b := range buttons {
			if b == active {
				b.Importance = widget.HighImportance
			} else {
				b.Importance = widget.MediumImportance
			}
			b.Refresh()
		}
		st.SetActiveTab(tabName)
		switch tabName {
		case "console":
			st.SetConsoleAlert(false)
		default:
			// Real rooms pass their GroupID as tabName (see wireTap(roomBtn, groupID,
			// ...) below); no other tabName reaches here
			// (contacts/groups/network/files have no indicator), so no roomBtnsByID
			// check is needed before SetRoomAlert: an entry for a tabName never read by
			// RoomAlert is harmless.
			st.SetRoomAlert(tabName, false)
		}
		refreshTabAlerts()
	}
	// Update the highlighting when a fixed tab's page is reached
	// PROGRAMMATICALLY (not by a tap on its button below), see
	// State.NavigateTab. Real rooms (tabName == GroupID) do not go through
	// here: no fixed button matches them.
	st.SetOnNavigateTab(func(tabName string) {
		switch tabName {
		case "console":
			setActive(consoleBtn, "console")
		case "network":
			setActive(networkBtn, "network")
		case "contacts":
			setActive(contactsBtn, "contacts")
		case "groups":
			setActive(groupsBtn, "groups")
		case "files":
			setActive(filesBtn, "files")
		}
	})
	wireTap := func(btn *widget.Button, tabName string, action func()) {
		orig := btn.OnTapped
		btn.OnTapped = func() {
			// Tapping the already active tab again does nothing: no rebuild of the
			// page (Nav.Replace from scratch).
			if btn == activeBtn {
				return
			}
			setActive(btn, tabName)
			if action != nil {
				action()
			} else if orig != nil {
				orig()
			}
		}
	}
	refreshTabAlerts = func() {
		setAlertIcon(consoleBtn, consoleBtn != activeBtn && st.ConsoleAlert())
		// File: red indicator while a received file waits to be saved, also
		// on the active page, as the desktop TUI's File tab.
		if len(st.ReceivedFiles()) > 0 {
			setButtonIcon(filesBtn, netDotRed())
		} else {
			setButtonIcon(filesBtn, nil)
		}
		// Room buttons (invited or accepted): the same yellow indicator as the
		// Console above, from chat.RoomState.OnChatMessage through
		// appstate.State.RoomAlert, for every real room (roomBtnsByID does not tell
		// two-member rooms from groups).
		for groupID, btn := range roomBtnsByID {
			setAlertIcon(btn, btn != activeBtn && st.RoomAlert(groupID))
		}
	}
	wireTap(consoleBtn, "console", nil)
	wireTap(networkBtn, "network", nil)
	wireTap(contactsBtn, "contacts", nil)
	wireTap(groupsBtn, "groups", nil)
	wireTap(filesBtn, "files", nil)
	setActive(consoleBtn, "console") // the Console is the page active right after boot
	st.SetOnReceivedFilesIndicator(func() { fyne.Do(refreshTabAlerts) })

	// navRow: fixed buttons and room buttons in ONE wrapping row, packed from
	// the left with a fixed gap (theme.Padding(), horizontal AND vertical):
	// open rooms follow the fixed buttons in the same flow, never on a
	// separate row below. layout.RowWrapLayout is part of Fyne since v2.7
	// (layout/rowwrap.go). AddRoomTab/RemoveRoomTab below work on this same
	// container; Add always appends at the end, so rooms always come after
	// the fixed buttons whatever the order they open in.
	// Order of the fixed buttons, the same on every platform: Console,
	// Network, Contacts, Groups, File.
	navRow := container.New(layout.NewRowWrapLayoutWithCustomPadding(theme.Padding(), theme.Padding()),
		hug(consoleBtn), hug(networkBtn), hug(contactsBtn), hug(groupsBtn), hug(filesBtn))
	roomRowObjByID := map[string]fyne.CanvasObject{}
	st.AddRoomTab = func(groupID string, build func() fyne.CanvasObject) {
		if existing, ok := roomBtnsByID[groupID]; ok {
			existing.OnTapped()
			return
		}
		roomBtn := widget.NewButton(wb(st.Win, groupID), nil)
		buttons = append(buttons, roomBtn)
		roomBtnsByID[groupID] = roomBtn
		wireTap(roomBtn, groupID, func() { st.Nav.Replace(build) })
		obj := hug(roomBtn)
		roomRowObjByID[groupID] = obj
		navRow.Add(obj)
		// navRow.Add() recomputes ONLY navRow's own layout (its buttons,
		// RowWrapLayout) and never propagates to root (the Border below,
		// top/outlet): if the new button makes navRow wrap onto a second row, root
		// would keep reserving the OLD height (one row) for top until something
		// else forces a full relayout, and the room tab would cover the page
		// menu. root.Refresh() here does that recomputation at once:
		// Container.Refresh() runs Layout() again with top's current height.
		root.Refresh()
		roomBtn.OnTapped()
	}

	// RemoveRoomTab is the Android equivalent of /grp-exit, see the field
	// comment in appstate.State. It goes back to the Console if the removed
	// room was the active one, so the user is not left on an orphan outlet.
	st.RemoveRoomTab = func(groupID string) {
		btn, ok := roomBtnsByID[groupID]
		if !ok {
			return
		}
		wasActive := btn == activeBtn
		delete(roomBtnsByID, groupID)
		st.DeleteRoomAlert(groupID)
		for i, b := range buttons {
			if b == btn {
				buttons = append(buttons[:i], buttons[i+1:]...)
				break
			}
		}
		if obj, ok := roomRowObjByID[groupID]; ok {
			navRow.Remove(obj)
			delete(roomRowObjByID, groupID)
			// Same reason as root.Refresh() in AddRoomTab above, the opposite case: if
			// navRow fits on one row again, root must notice at once and give the
			// extra room back to outlet.
			root.Refresh()
		}
		if wasActive {
			setActive(consoleBtn, "console")
			st.Nav.Replace(func() fyne.CanvasObject { return BuildConsole(a, st) })
		}
	}

	// Separator between the tab area (navRow, fixed buttons and rooms) and
	// the page area (outlet). A single widget.Separator here, not one per
	// page: BuildShell is built ONCE for the whole session and each page
	// replaces only outlet's content (Nav.Replace/Push), never top, so it
	// holds for every tab. A bare widget.Separator is fine here (unlike
	// navSeparator in buttonlayout.go): inside a VBox it stretches to full
	// width by itself.
	top := container.NewVBox(headerRow, navRow, widget.NewSeparator())
	outlet = container.NewStack()
	root = container.NewBorder(top, nil, nil, nil, outlet)
	return root, outlet
}

// netLabel names the network on the shell's network button, as the
// desktop's network tab: the network in use once connected, the
// configured one before.
func netLabel(st *appstate.State) string {
	if st.NetworkName != "" {
		return st.NetworkName
	}
	if netboot.NetKind(st.Config) == transport.KindI2P {
		return "I2P"
	}
	return "Tor"
}
