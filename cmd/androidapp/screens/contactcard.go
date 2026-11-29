package screens

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// BuildSendContactCard is /grp-contact-send: it picks which saved contact
// to present, asks for the mandatory out-of-band contact detail, then
// sends the card to the room members with a known device, as cmdSendContact/finishSendContact in tui.go. It reuses
// the whole /grp-file-send pipeline (eligibleFileRecipients, SendFile) with
// a prefix on the content (chat.ContactCardPrefix).
func BuildSendContactCard(a fyne.App, st *appstate.State, room *chat.RoomState) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_send_contact"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	// Page "⋮" menu BEFORE "<", leftmost.
	backRow := container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back))
	title := widget.NewLabel(i18n.T("tui.picker_title_send_contact"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}
	errLabel := newAutoHideLabel()
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	// sendCard is shared by the "self" button and every address book contact
	// below: same pipeline (mandatory out-of-band detail,
	// eligibleFileRecipients, SendFile), only the card fields change.
	sendCard := func(username, localName string, identityPub, mlkemPub, mldsaPub []byte) {
		recipients := eligibleFileRecipients(st, room)
		if len(recipients) == 0 {
			msg := i18n.T("android.err_send_file_no_device_recipients")
			if names := namesWithoutDevice(st, room); len(names) > 0 {
				msg = fmt.Sprintf(i18n.T("android.err_send_file_no_device_recipients_named"), strings.Join(names, ", "))
			}
			errLabel.SetText(msg)
			// Also in the Console (red indicator), as the other places sharing this
			// check (startSendFileFlow and the desktop cmdSendFile/cmdSendContact).
			st.AppendConsoleError(msg)
			return
		}
		errLabel.SetText("")
		ShowTextPrompt(
			fmt.Sprintf(i18n.T("tui.send_contact_hint_prompt"), username),
			i18n.T("android.send_contact_hint_placeholder"), "", st.Win,
			func(hint string) {
				if hint == "" {
					errLabel.SetText(i18n.T("android.err_offband_hint_required"))
					return
				}
				card := chat.ContactCard{
					Username:    username,
					LocalName:   localName,
					IdentityPub: base64.StdEncoding.EncodeToString(identityPub),
					MLKEMPub:    mlkemPub,
					MLDSAPub:    mldsaPub,
					Card:        st.KS.CardOf(identityPub),
					OffbandHint: hint,
				}
				cardJSON, _ := json.Marshal(card)
				data := append([]byte(chat.ContactCardPrefix), cardJSON...)
				// Recipient picker BEFORE the preset, in the desktop order
				// (finishSendContact, tui.go: hint, then
				// eligibleFileRecipients/sendFileRecipientsMode, then preset).
				showRecipientPickerPopup(st, room, recipients, func(chosen []shared.HexKey) {
					if len(chosen) == 0 {
						return
					}
					// Same speed and compression preset popup as /grp-file-send
					// (showPresetDialog, filetransfer.go), as on desktop where contact card and
					// file share it. onSent closes this page and goes back to the room.
					showPresetDialog(st, room, data, username+".contact", chosen, func() { st.Nav.Pop() })
				})
			})
	}

	list := container.NewVBox()
	// "self" as the first option shares OUR OWN card, not an entry of
	// st.KS.Contacts (our identity is never a Contact), as the "self" branch of
	// /cnt-info and the desktop "self" picker of /grp-contact-send.
	selfBtn := widget.NewButton("", func() {
		// No MLDSAPub: the model keeps no durable transport ML-DSA public key, as
		// on desktop.
		sendCard(st.KS.Username, "", st.KS.IdentityPubKey(), st.KS.MLKEMPubBytes(), nil)
	})
	list.Add(container.NewHBox(leadingButton(selfBtn, wb(st.Win, fmt.Sprintf(i18n.T("android.send_contact_self_label"), st.KS.Username)))))
	// LiveContacts() instead of st.KS.Contacts directly: the slice may be
	// replaced concurrently.
	for _, c := range st.LiveContacts() {
		btn := widget.NewButton("", func() {
			sendCard(c.Username, c.LocalName, c.IdentityPub, c.MLKEMPub, c.MLDSAPub)
		})
		list.Add(container.NewHBox(leadingButton(btn, wb(st.Win, contactLineLabel(c)))))
	}

	return container.NewVScroll(container.NewVBox(backRow, title, errLabel, list))
}

// showIncomingContactCardDialog shows the received card with an editable
// local name and accept/reject, as cmdSaveCard/cmdIgnoreCard in tui.go.
// introducedBy is whoever sent the card, except when the card describes the
// sender itself (that counts as a direct add); it feeds TrustLevel
// (keystore.Contact, Verified+IntroducedBy).
// fromPub is the identity key of the member who sent the card, recorded
// as the introducer.
func showIncomingContactCardDialog(st *appstate.State, fromUser string, fromPub []byte, card *chat.ContactCard) {
	display := card.Username
	if card.LocalName != "" {
		display = card.LocalName + " (" + card.Username + ")"
	}
	msgText := fmt.Sprintf(i18n.T("android.incoming_contact_card_msg"), fromUser, display)
	if card.OffbandHint != "" {
		msgText += "\n" + fmt.Sprintf(i18n.T("tui.contact_card_offband_hint"), card.OffbandHint)
	}
	msg := widget.NewLabel(msgText)
	msg.Wrapping = fyne.TextWrapWord

	nameEntry := widget.NewEntry()
	nameEntry.SetText(card.LocalName)
	nameEntry.SetPlaceHolder(card.Username)
	content := container.NewVBox(msg, nameEntry)
	// Wrapping alone is not enough for a very long token without spaces (the
	// nu://username/base64pubkey URI in msgText): without a container that
	// limits the width the popup grows to fit it, as in showIncomingFileDialog
	// and /cnt-info.
	scroll := container.NewVScroll(content)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.5))

	dialog.NewCustomConfirm(i18n.T("android.incoming_contact_card_title"), i18n.T("android.accept"), i18n.T("android.reject"), scroll,
		func(accept bool) {
			if !accept {
				return
			}
			pubBytes, err := base64.StdEncoding.DecodeString(card.IdentityPub)
			if err != nil || len(pubBytes) != 32 {
				ShowCopyableError(fmt.Errorf("%s", i18n.T("tui.err_card_invalid_pubkey")), st)
				return
			}
			if bytes.Equal(pubBytes, st.KS.IdentityPubKey()) {
				ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_contact_is_self")), st)
				return
			}
			// As addContactFromURI: the unique identifier is the IdentityPub, never the
			// self-declared name (as cmdSaveCard in tui.go).
			if _, exists := st.KS.GetContactByPub(pubBytes); exists {
				ShowCopyableError(fmt.Errorf(i18n.T("android.err_contact_exists"), card.Username), st)
				return
			}
			localName := nameEntry.Text
			if localName == "" {
				localName = card.Username
			}
			introducedBy, introducedByPub := fromUser, fromPub
			if bytes.Equal(introducedByPub, pubBytes) {
				introducedBy, introducedByPub = "", nil
			}
			c, err := security.ContactFromCard(card.Username, localName, pubBytes, card.Card)
			if err != nil {
				ShowCopyableError(err, st)
				return
			}
			c.IntroducedBy, c.IntroducedByPub = introducedBy, introducedByPub
			if saveErr := security.AddContact(st, c); saveErr != nil {
				ShowCopyableError(saveErr, st)
				return
			}
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.contact_added"), localName+" ("+card.Username+")"))
		}, st.Win).Show()
}
