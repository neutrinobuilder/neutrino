// Package screens builds the Android app pages with Fyne: wizard, unlock,
// bootstrap, Console, contacts, groups, room tabs, devices, settings, file
// transfers and QR exchange.
package screens

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
	"neutrino/internal/version"
)

// appMenuItems are the APPLICATION commands, ONLY in the global "⋮" menu
// (BuildOverflowMenu), NEVER in a page menu, in the main shell's header,
// connected or not: none of these entries needs a connection (Backup,
// Sync, Nuke, Share, QR never touch the room network).
//
// Order, as the other menus with their own entries (grpMenuBtn in
// room_tab.go): informative first, actions after, terminal or destructive
// ones (Quit) last. "Settings" (BuildAppSettings) holds theme, language,
// lock, nuke (secure wipe included), identity (backup included), devices
// and the advanced parameters: each command in one place. "Info" shows ONLY the version number (internal/version,
// shared with /info on the Linux TUI), to tell at a glance whether the
// installed APK is the latest build. "Share" (share.go, BuildShare) shows
// the QR code of our identity.
func appMenuItems(a fyne.App, st *appstate.State) []*fyne.MenuItem {
	return []*fyne.MenuItem{
		fyne.NewMenuItem(i18n.T("android.app_settings_title"), func() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildAppSettings(a, st) })
		}),
		// Info: the only source of version/build in the app.
		fyne.NewMenuItem(i18n.T("android.info_menu_item"), func() {
			showHelpDialogWithCopy(i18n.T("android.info_title"), appInfoBody(), st.Win)
		}),
		// "Add contact" is reachable also before connecting: Keystore.AddContact
		// only writes locally (see add_contact.go).
		fyne.NewMenuItem(i18n.T("android.add_contact"), func() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildAddContact(a, st) })
		}),
		fyne.NewMenuItem(i18n.T("android.share_menu_item"), func() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildShare(a, st) })
		}),
		fyne.NewMenuItem(i18n.T("android.qr_send_title"), func() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildQRSend(a, st) })
		}),
		fyne.NewMenuItem(i18n.T("android.qr_receive_title"), func() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildQRReceive(a, st) })
		}),
		// Quit is the last entry, terminal, as grpMenuBtn (room_tab.go:
		// "Leave room" last); confirmQuit (quit.go) asks for confirmation
		// before running doQuit.
		fyne.NewMenuItem(i18n.T("android.quit_title"), func() {
			confirmQuit(a, st)
		}),
	}
}

// universalPageItems are the commands that act everywhere: appended after
// any page-specific entries (room_tab.go: grpMenuBtn) or, for pages
// without entries of their own, the whole menu (see generalPageMenuButton
// below). Incoming invites are a popup shown as the knock arrives
// (screens/inviteinbox.go, queued one at a time), so they have no menu
// entry.
func universalPageItems(st *appstate.State) []*fyne.MenuItem {
	return []*fyne.MenuItem{
		// Page help, the only universal entry left.
		fyne.NewMenuItem(i18n.T("android.page_help_title"), func() {
			text := st.PageHelp()
			if text == "" {
				text = i18n.T("android.page_help_fallback")
			}
			showHelpDialog(i18n.T("android.page_help_title"), text, st.Win)
		}),
	}
}

// newOverflowMenuButton is the "⋮" button (kebab: these are actions, not
// navigation destinations, which stay on the shell's fixed buttons) shared
// by every place that shows a command menu. extraItems are the category
// entries (cnt/grp), appended AFTER the general ones; empty for a general
// menu.
func newOverflowMenuButton(st *appstate.State, extraItems func() []*fyne.MenuItem) *widget.Button {
	var btn *widget.Button
	btn = widget.NewButtonWithIcon("", theme.MoreVerticalIcon(), func() {
		items := extraItems()
		widget.ShowPopUpMenuAtRelativePosition(
			fyne.NewMenu("", items...),
			st.Win.Canvas(),
			fyne.NewPos(0, btn.Size().Height),
			btn,
		)
	})
	return btn
}

// BuildOverflowMenu is the APPLICATION "⋮" menu, in the main shell's
// header (BuildShell, BEFORE the "Neutrino" label). ONLY
// application commands, never universal or page entries, which live only
// in page menus (generalPageMenuButton below and grpMenuBtn in
// room_tab.go): it does not know which panel the user is on.
func BuildOverflowMenu(a fyne.App, st *appstate.State) *widget.Button {
	return newOverflowMenuButton(st, func() []*fyne.MenuItem { return appMenuItems(a, st) })
}

// generalPageMenuButton is the PAGE "⋮" menu for every page WITHOUT
// commands of its own (Console, Network, Contacts, Groups, File, Settings,
// Backup, Sync, ...). It holds ONLY universalPageItems, never appMenuItems;
// room is always nil here. Group rooms build their own menu in room_tab.go
// (grpMenuBtn: room entries FIRST, then universalPageItems), and any page
// with entries of its own builds its menu through newOverflowMenuButton.
func generalPageMenuButton(st *appstate.State) *widget.Button {
	return newOverflowMenuButton(st, func() []*fyne.MenuItem { return universalPageItems(st) })
}

// appInfoBody is the text of the "Info" dialog: the version, followed by
// the "Components:" block listing the embedded Tor and i2pd libraries.
func appInfoBody() string {
	s := fmt.Sprintf(i18n.T("android.info_body"), version.Full())
	if b := version.ComponentBlock(); b != "" {
		s += "\n" + strings.TrimSuffix(b, "\n")
	}
	return s
}
