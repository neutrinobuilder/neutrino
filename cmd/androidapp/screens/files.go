package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildFiles shows ALL file transfers in progress or finished, of any
// room: the equivalent of the global "File" tab of the desktop TUI
// (tui.go: isFiles, renderFileProgressView), fed by st.Progress (shared
// registry, see appstate.State and roomconnect.go). Read-only, no buttons,
// as on every platform. The tab is rebuilt at every tap on the shell's
// "File" button (st.Nav.Replace in shell.go), so the snapshot is current
// whenever the page opens.
func BuildFiles(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_files"))
	list := container.NewVBox()
	var content *fyne.Container
	refresh := func() {
		// The rebuilt list resizes only itself: the page is laid out
		// again so nothing below keeps the old position.
		if content != nil {
			defer content.Refresh()
		}
		list.RemoveAll()
		section := receivedFilesSection(st)
		if section != nil {
			list.Add(section)
		}
		transfers := st.Progress.Snapshot()
		if section == nil && len(transfers) == 0 {
			list.Add(wrappedLabel(i18n.T("tui.files_tab_empty")))
		}
		for _, p := range transfers {
			total, done, failed, complete, chunksDone, chunksPending, chunksTotal := p.Snapshot()
			// The same direction arrows as the TUI Files tab: "↑" sent,
			// "↓" received (both in the bundled fonts).
			direction := "↓"
			if p.Outgoing {
				direction = "↑"
			}
			// Sender, file, recipient, as the TUI row ("↑ me file peer").
			from, to := st.KS.Username, p.Peer
			if !p.Outgoing {
				from, to = p.Peer, st.KS.Username
			}
			nameLabel := widget.NewLabel(fmt.Sprintf("%s %s %s %s", direction, from, p.Label, to))
			nameLabel.Wrapping = fyne.TextWrapWord
			list.Add(nameLabel)
			bar := widget.NewProgressBar()
			if total > 0 {
				bar.SetValue(float64(done) / float64(total))
			}
			list.Add(bar)
			pct := 0.0
			if total > 0 {
				pct = min(float64(done)/float64(total), 1)
			}
			status := fmt.Sprintf("%s %.0f%%", i18n.T("android.file_transfer_in_progress"), pct*100)
			if complete {
				if failed {
					status = i18n.T("android.file_transfer_failed")
				} else {
					status = i18n.T("android.file_transfer_done")
				}
			}
			if chunksTotal > 0 {
				var chunkDetail string
				if p.Outgoing {
					chunkDetail = fmt.Sprintf(i18n.T("tui.files_tab_chunks_sent"), chunksDone, chunksTotal)
				} else {
					chunkDetail = fmt.Sprintf(i18n.T("tui.files_tab_chunks_received"), chunksDone, chunksPending, chunksTotal)
				}
				status = status + " - " + chunkDetail
			}
			statusLabel := widget.NewLabel(status)
			statusLabel.Wrapping = fyne.TextWrapWord
			list.Add(statusLabel)
			list.Add(widget.NewSeparator())
		}
	}
	refresh()
	st.SetOnFileProgress(func() { fyne.Do(refresh) })
	st.SetOnReceivedFilesChanged(func() { fyne.Do(refresh) })

	// Page "⋮" menu on the left, as on every page.
	content = container.NewVBox(hug(generalPageMenuButton(a, st)), list)
	return container.NewVScroll(content)
}
