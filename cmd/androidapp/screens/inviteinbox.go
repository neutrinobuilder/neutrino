package screens

import (
	"bytes"
	"context"
	"fmt"
	"neutrino/internal/client"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/knock"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// showInviteDialog shows an incoming room invite as a modal popup in the
// foreground: host, other members and, for a host not yet in the address
// book, its key for an out-of-band check, with "Accept" and "Reject" buttons.
// onClose is ALWAYS called, on Accept and on Reject: the caller
// (showNextQueuedInvite) uses it to show the next queued invite, one popup
// at a time.
func showInviteDialog(a fyne.App, st *appstate.State, k shared.KnockPayload, onClose func()) {
	others := make([]string, 0, len(k.Members))
	for _, mi := range k.Members {
		if !bytes.Equal(mi.IdentityPub, st.KS.IdentityPubKey()) && !bytes.Equal(mi.IdentityPub, k.FromIdentityPub) {
			others = append(others, mi.Username)
		}
	}
	msgText := fmt.Sprintf(i18n.T("tui.knock_group_invite"), k.FromUsername, k.GroupID)
	if len(others) > 0 {
		msgText += fmt.Sprintf(i18n.T("tui.knock_group_invite_with_others"), strings.Join(others, ", "))
	}
	// Sender not yet in the address book: show the key for an out-of-band
	// check before accepting, as on desktop.
	if len(k.FromIdentityPub) == 32 {
		if _, ok := st.KS.GetContactByPub(k.FromIdentityPub); !ok {
			uri := client.IdentityURI(k.FromUsername, st.KS.CardOf(k.FromIdentityPub))
			msgText += "\n\n" + fmt.Sprintf(i18n.T("tui.knock_key_line"), uri)
		}
	}
	msg := widget.NewLabel(msgText)
	msg.Wrapping = fyne.TextWrapWord

	title := widget.NewLabel(i18n.T("android.incoming_room_invite_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	// Visible border around the WHOLE popup (title, message, buttons): title
	// and Accept/Reject buttons are built as the dialog's own content
	// (dialog.NewCustomWithoutButtons, as showHelpDialog/showInfo/
	// ShowCopyableError do) instead of the outer chrome of NewCustomConfirm,
	// so a single newThemedBorder encloses all of them.
	var d *dialog.CustomDialog
	acceptBtn := widget.NewButton(wb(st.Win, i18n.T("android.accept")), func() {
		acceptInvite(a, st, k)
		d.Hide()
		onClose()
	})
	acceptBtn.Importance = widget.SuccessImportance
	rejectBtn := widget.NewButton(wb(st.Win, i18n.T("android.reject")), func() {
		declineInvite(st, k)
		d.Hide()
		onClose()
	})
	rejectBtn.Importance = widget.DangerImportance

	// Wrapping alone is not enough for a very long token without spaces (the
	// nu://... URI shown when the sender is not yet in the address book, a
	// few lines above) or a long list of other members: without a container
	// that limits width and height the popup grows and pushes Accept/Reject
	// off screen. Same treatment as
	// showIncomingContactCardDialog/showIncomingFileDialog.
	scroll := container.NewVScroll(msg)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))

	answers := container.NewHBox(hug(acceptBtn), hug(rejectBtn))
	inner := container.NewVBox(title, scroll, answers)
	content := armAfterBlock(container.NewStack(container.NewPadded(inner), newThemedBorder()), answers)

	d = dialog.NewCustomWithoutButtons("", content, st.Win)
	d.Show()
}

// showNextQueuedInvite shows the next queued invite (st.NextInvite) as a
// modal popup; a no-op if a popup is already open or the queue is empty.
// Called by the automatic consumer (shell.go, at every new knock) and after
// each decision, to resume on the rest: the only function that drives the
// queue.
func showNextQueuedInvite(a fyne.App, st *appstate.State) {
	k, ok := st.NextInvite()
	if !ok {
		return
	}
	showInviteDialog(a, st, k, func() {
		st.InviteDialogClosed()
		showNextQueuedInvite(a, st)
	})
}

// declineInvite tells the host the invite was rejected, fire-and-forget
// through /knock (knock.Send has its own retries), as reinviteMember
// (groupmembers.go) and declineInvite in tui.go: the host can tell "not
// seen yet" from "rejected".
func declineInvite(st *appstate.State, k shared.KnockPayload) {
	if k.FromAddr == "" || len(k.FromIdentityPub) == 0 {
		return
	}
	go func() {
		_ = knock.Send(context.Background(), st.Transport, k.GroupID, k.FromAddr, k.FromIdentityPub, st.KS.SealKnockTo, shared.KnockPayload{
			Type:            "invite_declined",
			FromUsername:    st.KS.Username,
			FromIdentityPub: st.KS.IdentityPubKey(),
			GroupID:         k.GroupID,
		})
	}()
}
