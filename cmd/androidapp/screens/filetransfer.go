package screens

import (
	"fmt"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// eligibleFileRecipients mirrors eligibleFileRecipients in tui.go: only
// room members whose device is recognized (MemberDeviceKnown), since a
// file's key is sealed to the recipient's device. Returns member keys.
func eligibleFileRecipients(st *appstate.State, room *chat.RoomState) []shared.HexKey {
	users := room.OnlineSnapshot()
	out := make([]shared.HexKey, 0, len(users))
	for _, u := range users {
		if u == room.MyKey {
			continue
		}
		if room.MemberDeviceKnown(u) {
			out = append(out, u)
		}
	}
	return out
}

// namesWithoutDevice lists the display names of the room's CONNECTED
// members (ourselves excluded) that fail MemberDeviceKnown, the exact
// complement of eligibleFileRecipients, used to tell the user who is
// missing when a send is refused (as namesWithoutDevice in tui.go).
func namesWithoutDevice(st *appstate.State, room *chat.RoomState) []string {
	users := room.OnlineSnapshot()
	names := make([]string, 0, len(users))
	for _, u := range users {
		if u == room.MyKey {
			continue
		}
		if room.MemberDeviceKnown(u) {
			continue
		}
		names = append(names, memberDisplayName(st, room, u))
	}
	return names
}

// startSendFileFlow starts /grp-file-send with the native Android picker
// instead of the desktop's file browser (cmdSendFile, tui.go); the rest of
// the flow (eligible recipients, recipient picker, speed preset, offer) is
// the same.
func startSendFileFlow(st *appstate.State, room *chat.RoomState) {
	recipients := eligibleFileRecipients(st, room)
	if len(recipients) == 0 {
		msg := i18n.T("android.err_send_file_no_device_recipients")
		if names := namesWithoutDevice(st, room); len(names) > 0 {
			msg = fmt.Sprintf(i18n.T("android.err_send_file_no_device_recipients_named"), strings.Join(names, ", "))
		}
		ShowCopyableError(fmt.Errorf("%s", msg), st)
		return
	}

	pickFileToOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil || reader == nil {
			return
		}
		defer reader.Close()
		data, readErr := io.ReadAll(reader)
		fileName := reader.URI().Name()
		fyne.Do(func() { onFileChosenForSend(st, room, recipients, data, fileName, readErr) })
	}, st.Win)
}

// onFileChosenForSend continues startSendFileFlow on the UI goroutine once
// the picked file has been read (readErr: the read failure, if any).
func onFileChosenForSend(st *appstate.State, room *chat.RoomState, recipients []shared.HexKey, data []byte, fileName string, readErr error) {
	if readErr != nil {
		ShowCopyableError(readErr, st)
		return
	}
	// Size limit (FileTransferMaxSizeMiB, Advanced settings), as
	// onFileChosenForSend in tui.go, checked BEFORE any costly work
	// (compression, encryption). Unlike the desktop (os.Stat on the path,
	// before reading) the check comes after io.ReadAll: the native picker
	// (SAF, content://) does not expose the size without opening the stream.
	// It still avoids the double RAM peak of compression and encryption on a
	// refused file.
	maxMiB := chat.FileTransferMaxSizeMiB()
	if limitBytes := int64(maxMiB) * 1024 * 1024; int64(len(data)) > limitBytes {
		sizeMiB := int64(len(data)) / (1024 * 1024)
		ShowCopyableError(fmt.Errorf("%s", fmt.Sprintf(i18n.T("tui.err_send_file_too_large"), sizeMiB, maxMiB)), st)
		return
	}
	// Recipient picker, in the desktop order (sendFileRecipientsMode, tui.go):
	// file first, then recipients, then preset. All preselected (opt-out), as
	// "Invite selected" in contacts.go.
	showRecipientPickerPopup(st, room, recipients, func(chosen []shared.HexKey) {
		if len(chosen) == 0 {
			return
		}
		showPresetDialog(st, room, data, fileName, chosen, nil)
	})
}

// showRecipientPickerPopup shows a popup with a checkbox per eligible
// recipient (all preselected) and a confirm button, as
// sendFileRecipientsMode in tui.go; like showContactPickerPopup but with
// multiple selection.
// eligible holds member keys.
func showRecipientPickerPopup(st *appstate.State, room *chat.RoomState, eligible []shared.HexKey, onConfirm func(recipients []shared.HexKey)) {
	selected := make(map[shared.HexKey]bool, len(eligible))
	list := container.NewVBox()
	for _, u := range eligible {
		selected[u] = true
		chk := widget.NewCheck("", func(on bool) { selected[u] = on })
		chk.SetChecked(true)
		list.Add(newWrappingCheck(memberDisplayName(st, room, u), chk))
	}
	var d dialog.Dialog
	confirmBtn := widget.NewButton(wb(st.Win, i18n.T("android.continue")), func() {
		recipients := make([]shared.HexKey, 0, len(eligible))
		for _, u := range eligible {
			if selected[u] {
				recipients = append(recipients, u)
			}
		}
		d.Hide()
		onConfirm(recipients)
	})
	scroll := container.NewVScroll(container.NewVBox(list, hug(confirmBtn)))
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d = dialog.NewCustom(i18n.T("android.send_file_recipients_title"), i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}

// showPresetDialog mirrors renderFilePresetPicker in tui.go: a choice
// between the "slow" preset (default, more reliable) and "warp" (larger
// chunks, faster but more sensitive to unstable connections). Also used by
// /grp-contact-send (contactcard.go), as on desktop where contact card and
// file share the same popup. onSent (may be nil) runs after a successful
// send, for callers that need to do more (e.g. go back to the room).
func showPresetDialog(st *appstate.State, room *chat.RoomState, data []byte, fileName string, recipients []shared.HexKey, onSent func()) {
	// compressCheck: compression flag (strong LZMA2/XZ pack) for THIS send,
	// defaulting to StrongCompressionEnabled (Advanced settings,
	// chat.StrongCompressionDefault), the same field and the same default-only
	// role as on desktop.
	compressCheck := widget.NewCheck("", nil)
	compressCheck.SetChecked(chat.StrongCompressionDefault())
	compressCheckRow := newWrappingCheck(i18n.T("android.send_file_compress_label"), compressCheck)

	send := func(preset string) {
		strongCompression := compressCheck.Checked
		go func() {
			_, err := room.SendFile(room.Ctx, data, fileName, recipients, preset, strongCompression)
			if err != nil {
				fyne.Do(func() { ShowCopyableError(err, st) })
				return
			}
			if onSent != nil {
				fyne.Do(onSent)
			}
		}()
	}
	slowBtn := widget.NewButton(wb(st.Win, i18n.T("android.send_file_preset_slow")), func() {})
	warpBtn := widget.NewButton(wb(st.Win, i18n.T("android.send_file_preset_warp")), func() {})
	// As in showIncomingFileDialog below: a long file name without Wrapping or
	// a container limiting its width would make the popup wider than the
	// screen.
	msgLabel := leftAlignedMessage(fmt.Sprintf(i18n.T("android.send_file_preset_title"), fileName, len(recipients)))
	inner := container.NewVBox(
		msgLabel,
		hug(slowBtn), hug(warpBtn),
		compressCheckRow,
	)
	scroll := container.NewVScroll(inner)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d := dialog.NewCustom(i18n.T("android.send_file_title"), i18n.T("android.cancel"), scroll, st.Win)
	slowBtn.OnTapped = func() { d.Hide(); send("slow") }
	warpBtn.OnTapped = func() { d.Hide(); send("warp") }
	d.Show()
}

// showIncomingFileDialog shows the received offer (name and size already
// decrypted) with accept/reject, as the fileOfferMode popup in tui.go. The
// message sits in leftAlignedMessage (Wrapping on) inside a Scroll with
// SetMinSize, as showConfirm/showInfo (helpdialog.go): a bare widget.Label
// would grow to fit the whole line, file name included, and the popup
// would be wider than the screen.
func showIncomingFileDialog(st *appstate.State, room *chat.RoomState, it *chat.IncomingTransfer) {
	msg := fmt.Sprintf(i18n.T("android.incoming_file_offer"), it.FromUser, it.FileName, it.FileSize)
	scroll := container.NewVScroll(leftAlignedMessage(msg))
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))
	d := dialog.NewCustomConfirm(i18n.T("android.incoming_file_title"), i18n.T("android.accept"), i18n.T("android.reject"),
		scroll, func(accept bool) {
			if _, open := incomingOfferDialogs[it.TransferID]; !open {
				return // closed by closeIncomingFileDialog: the offer expired
			}
			delete(incomingOfferDialogs, it.TransferID)
			go func() {
				if accept {
					room.AcceptIncoming(it)
				} else {
					_ = room.Cli.SendFileReject(room.Ctx, it.FromUserID, it.TransferID)
					room.RejectIncomingOffer(it)
				}
			}()
		}, st.Win)
	incomingOfferDialogs[it.TransferID] = d
	d.Show()
}

// incomingOfferDialogs are the incoming-file popups on screen, by transfer
// ID (UI goroutine only).
var incomingOfferDialogs = map[string]dialog.Dialog{}

// closeIncomingFileDialog closes the popup of an offer its sender
// expired, without answering it.
func closeIncomingFileDialog(transferID string) {
	d, open := incomingOfferDialogs[transferID]
	if !open {
		return
	}
	delete(incomingOfferDialogs, transferID)
	d.Hide()
}
