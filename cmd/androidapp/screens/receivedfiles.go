package screens

import (
	"fmt"
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/i18n"
)

// receiveFile lists a received file, verified and decrypted, and asks
// save or cancel about it unless another file's question is open. The
// file stays listed until it is written or cancelled, whatever happens
// to the room or the network meanwhile.
func receiveFile(st *appstate.State, name, from string, data []byte) {
	st.AddReceivedFile(name, from, data)
	askNextReceivedFile(st)
}

// recvAskDialog is the open question about a received file (UI goroutine
// only).
var recvAskDialog *dialog.CustomDialog

// askNextReceivedFile asks about the oldest file waiting, one at a time;
// once no file waits, it shows the offers held meanwhile.
func askNextReceivedFile(st *appstate.State) {
	st.SetOnReceivedCleared(func() {
		fyne.Do(func() {
			if recvAskDialog != nil {
				recvAskDialog.Hide()
				recvAskDialog = nil
			}
			heldOffers = nil
		})
	})
	if rf := st.NextReceivedFileToAsk(); rf != nil {
		askReceivedFile(st, rf)
		return
	}
	if !st.HasReceivedFiles() {
		showHeldOffers(st)
	}
}

// askReceivedFile opens the mandatory question about rf: Save opens the
// native save page, Cancel discards the file. It has no other way to
// close.
func askReceivedFile(st *appstate.State, rf *appstate.ReceivedFile) {
	var d *dialog.CustomDialog
	save := widget.NewButton(i18n.T("tui.recv_file_save"), func() {
		d.Hide()
		recvAskDialog = nil
		saveReceivedFile(st, rf)
	})
	cancel := widget.NewButton(i18n.T("tui.recv_file_cancel"), func() {
		d.Hide()
		recvAskDialog = nil
		name := rf.Name
		st.DropReceivedFile(rf.ID)
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.recv_file_discarded"), name))
		st.EndAsk()
		askNextReceivedFile(st)
	})
	text := fmt.Sprintf(i18n.T("tui.recv_file_ask"), rf.Name, rf.From, (len(rf.Data)+1023)/1024)
	body := container.NewVBox(leftAlignedMessage(text), save, cancel)
	d = dialog.NewCustomWithoutButtons(i18n.T("android.incoming_file_title"), armAfterBlock(body, save, cancel), st.Win)
	recvAskDialog = d
	d.Show()
}

// saveReceivedFile asks where to write rf (native save page, its name
// proposed). rf leaves the list only once written; a cancelled page or a
// failed write bring its question back.
func saveReceivedFile(st *appstate.State, rf *appstate.ReceivedFile) {
	id, data := rf.ID, rf.Data
	again := func() {
		if receivedFileListed(st, id) {
			askReceivedFile(st, rf)
			return
		}
		st.EndAsk()
		askNextReceivedFile(st)
	}
	pickFileToSave(rf.Name, func(writer fyne.URIWriteCloser, err error) {
		if err != nil {
			fyne.Do(func() { ShowCopyableError(err, st); again() })
			return
		}
		if writer == nil {
			fyne.Do(again)
			return
		}
		if !receivedFileListed(st, id) {
			// Cleared while the page was open: its content is gone.
			_ = writer.Close()
			fyne.Do(again)
			return
		}
		_, werr := writer.Write(data)
		if cerr := writer.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			fyne.Do(func() { ShowCopyableError(werr, st); again() })
			return
		}
		msg := fmt.Sprintf(i18n.T("tui.recv_file_saved"), writer.URI().Name())
		fyne.Do(func() {
			st.DropReceivedFile(id)
			st.AppendConsoleEvent(msg)
			showInfo(i18n.T("android.file_saved_title"), msg, st.Win)
			st.EndAsk()
			askNextReceivedFile(st)
		})
	}, st.Win)
}

func receivedFileListed(st *appstate.State, id uint64) bool {
	for _, rf := range st.ReceivedFiles() {
		if rf.ID == id {
			return true
		}
	}
	return false
}

// heldOffer is an incoming file offer that arrived while a received file
// waited for its answer.
type heldOffer struct {
	room *chat.RoomState
	it   *chat.IncomingTransfer
}

// heldOffers are shown once no received file waits (UI goroutine only).
var heldOffers []heldOffer

// offerIncomingFile shows the offer, or holds it while a received file
// waits for its answer.
func offerIncomingFile(st *appstate.State, room *chat.RoomState, it *chat.IncomingTransfer) {
	if st.HasReceivedFiles() {
		heldOffers = append(heldOffers, heldOffer{room, it})
		return
	}
	showIncomingFileDialog(st, room, it)
}

// dropHeldOffer forgets a held offer its sender expired.
func dropHeldOffer(transferID string) {
	heldOffers = slices.DeleteFunc(heldOffers, func(h heldOffer) bool { return h.it.TransferID == transferID })
}

// showHeldOffers shows the offers held while files waited.
func showHeldOffers(st *appstate.State) {
	held := heldOffers
	heldOffers = nil
	for _, h := range held {
		showIncomingFileDialog(st, h.room, h.it)
	}
}
