package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// receiveFile lists a received file, verified and decrypted, and opens its
// save page unless another one opened this way is still on screen. The
// file stays listed (Files page: Save, Discard) until it is written or
// discarded, whatever happens to the room or the network meanwhile.
func receiveFile(st *appstate.State, name, from string, data []byte) {
	st.AddReceivedFile(name, from, data)
	offerNextReceivedFile(st)
}

// offerNextReceivedFile opens the save page of the oldest file not yet
// offered, one at a time.
func offerNextReceivedFile(st *appstate.State) {
	if rf := st.NextReceivedFileToOffer(); rf != nil {
		saveReceivedFile(st, rf, true)
	}
}

// saveReceivedFile asks where to write rf (native save page, its name
// proposed). rf leaves the list only once written; a cancelled page or a
// failed write keep it. auto is true for a page opened by
// offerNextReceivedFile.
func saveReceivedFile(st *appstate.State, rf *appstate.ReceivedFile, auto bool) {
	id, data := rf.ID, rf.Data
	done := func() {
		if auto {
			st.EndAutoSave()
		}
		offerNextReceivedFile(st)
	}
	pickFileToSave(rf.Name, func(writer fyne.URIWriteCloser, err error) {
		if err != nil {
			fyne.Do(func() { ShowCopyableError(err, st); done() })
			return
		}
		if writer == nil {
			fyne.Do(done)
			return
		}
		if !receivedFileListed(st, id) {
			// Discarded while the page was open: its content is gone.
			_ = writer.Close()
			fyne.Do(done)
			return
		}
		_, werr := writer.Write(data)
		if cerr := writer.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			fyne.Do(func() { ShowCopyableError(werr, st); done() })
			return
		}
		msg := fmt.Sprintf(i18n.T("tui.recv_file_saved"), writer.URI().Name())
		fyne.Do(func() {
			st.DropReceivedFile(id)
			st.AppendConsoleEvent(msg)
			showInfo(i18n.T("android.file_saved_title"), msg, st.Win)
			done()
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

// receivedFilesSection lists the files still to save, each with Save and
// Discard, nil if there are none.
func receivedFilesSection(st *appstate.State) fyne.CanvasObject {
	files := st.ReceivedFiles()
	if len(files) == 0 {
		return nil
	}
	box := container.NewVBox()
	title := widget.NewLabelWithStyle(i18n.T("tui.files_to_save_title"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	title.Wrapping = fyne.TextWrapWord
	box.Add(title)
	for _, rf := range files {
		rf := rf
		row := widget.NewLabel(fmt.Sprintf(i18n.T("tui.files_to_save_row"), rf.Name, rf.From, len(rf.Data)/1024))
		row.Wrapping = fyne.TextWrapWord
		save := widget.NewButton(i18n.T("android.save"), func() {
			// A save page opened by itself that never came back (or is
			// still open) does not hold the next files back.
			st.EndAutoSave()
			saveReceivedFile(st, rf, false)
		})
		discard := widget.NewButton(i18n.T("android.discard"), func() {
			name := rf.Name
			st.DropReceivedFile(rf.ID)
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.recv_file_discarded"), name))
		})
		box.Add(row)
		box.Add(container.NewHBox(hug(save), hug(discard)))
	}
	box.Add(widget.NewSeparator())
	return box
}
