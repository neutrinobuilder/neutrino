package screens

import (
	"fmt"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// pingProbeCount is the number of probes per session, the same fixed
// value as the desktop (doPing, tui.go).
const pingProbeCount = 5

// startRoomPing is the entry point of /grp-ping: with a single other member
// it pings directly, otherwise it opens the picker (as cmdPing in tui.go).
// candidates are the keys of the room's known members (self excluded,
// offline ones INCLUDED: any known member can be tried, the "not yet
// connected" error comes at send time if the peer is not authenticated on
// the WS session).
func startRoomPing(a fyne.App, st *appstate.State, room *chat.RoomState) {
	var candidates []shared.HexKey
	for _, mb := range room.MembersSnapshot() {
		if key := chat.MemberKey(mb); key != "" && key != room.MyKey {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) == 0 {
		showInfo(i18n.T("android.ping_title"), i18n.T("android.err_ping_no_members"), st.Win)
		return
	}
	if len(candidates) == 1 {
		doPing(st, room, candidates[0])
		return
	}
	st.Nav.Push(func() fyne.CanvasObject { return buildPingPicker(a, st, room, candidates) })
}

// buildPingPicker lists the known members to choose whom to ping, reached
// only when there is more than one (with a single other member
// startRoomPing pings directly).
func buildPingPicker(a fyne.App, st *appstate.State, room *chat.RoomState, candidates []shared.HexKey) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_ping"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.ping_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	list := container.NewVBox()
	for _, key := range candidates {
		key := key
		btn := widget.NewButton(wb(st.Win, memberDisplayName(st, room, key)), func() {
			st.Nav.Pop()
			doPing(st, room, key)
		})
		list.Add(hug(btn))
	}

	// Page "⋮" menu BEFORE "<", leftmost.
	content := container.NewVBox(container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)), title, widget.NewSeparator(), list)
	return container.NewVScroll(content)
}

// doPing starts a session of pingProbeCount probes toward member peerKey
// and shows a dialog updated live as replies arrive (as doPing in tui.go).
// peerKey must be connected now (authenticated WS session): a known but
// offline member fails at once with a dedicated message, without the
// dialog.
func doPing(st *appstate.State, room *chat.RoomState, peerKey shared.HexKey) {
	peerUID := room.Cli.LookupUserID(peerKey)
	if peerUID == "" {
		showInfo(i18n.T("android.ping_title"), i18n.T("android.err_peer_not_connected_yet"), st.Win)
		return
	}
	seqBase := client.PingSeqBase()
	if !room.StartPing(pingProbeCount, seqBase) {
		showInfo(i18n.T("android.ping_title"), i18n.T("android.err_ping_in_progress"), st.Win)
		return
	}

	displayName := memberDisplayName(st, room, peerKey)
	body := widget.NewLabel(fmt.Sprintf(i18n.T("android.ping_start"), displayName, pingProbeCount))
	body.Wrapping = fyne.TextWrapWord
	var d *dialog.CustomDialog
	back := widget.NewButton("<", func() { d.Hide() })
	content := container.NewVBox(hug(back), body)
	d = dialog.NewCustomWithoutButtons(i18n.T("android.ping_title"), content, st.Win)
	room.OnPingUpdate = func(text string) {
		fyne.Do(func() { body.SetText(body.Text + "\n" + text) })
	}
	d.SetOnClosed(func() { room.OnPingUpdate = nil })
	d.Show()

	go func() {
		for i := range uint64(pingProbeCount) {
			sentAt := time.Now().UnixNano()
			_ = room.Cli.SendPingProbe(room.Ctx, peerUID, seqBase+i, sentAt)
			if i < pingProbeCount-1 {
				time.Sleep(1 * time.Second)
			}
		}
	}()
}
