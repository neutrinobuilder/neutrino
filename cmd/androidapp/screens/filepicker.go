package screens

import (
	"fmt"
	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
)

// pickFileToOpen and pickFileToSave open the system file pickers (a file
// to read, where to write one). Variables so that the tests can supply a
// file without a native picker.
var (
	pickFileToOpen = func(cb func(fyne.URIReadCloser, error), win fyne.Window) {
		dialog.ShowFileOpen(cb, win)
	}
	pickFileToSave = func(fileName string, cb func(fyne.URIWriteCloser, error), win fyne.Window) {
		d := dialog.NewFileSave(cb, win)
		d.SetFileName(fileName)
		d.Show()
	}
)

// saveToFile asks where to save data (native save dialog, fileName
// proposed) and writes it there. A saved file is reported on the Console
// and in a popup, a write error in the error popup, both on the UI
// goroutine whatever goroutine the picker calls back on.
func saveToFile(st *appstate.State, fileName string, data []byte) {
	pickFileToSave(fileName, func(writer fyne.URIWriteCloser, err error) {
		if err != nil {
			fyne.Do(func() { ShowCopyableError(err, st) })
			return
		}
		if writer == nil {
			return
		}
		_, werr := writer.Write(data)
		if cerr := writer.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			fyne.Do(func() { ShowCopyableError(werr, st) })
			return
		}
		msg := fmt.Sprintf(i18n.T("tui.recv_file_saved"), writer.URI().Name())
		fyne.Do(func() {
			st.AppendConsoleEvent(msg)
			showInfo(i18n.T("android.file_saved_title"), msg, st.Win)
		})
	}, st.Win)
}
