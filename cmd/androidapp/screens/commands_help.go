package screens

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
)

// BuildCommandsHelp shows the full list of slash commands, the Android
// equivalent of /help on desktop (tui.go: m.helpMode/renderHelp, a
// full-screen popup). client.CommandList() is the same source used by the
// live suggestion palette, already localized and ordered (/help first,
// then alphabetical): no copy of the command table.
func BuildCommandsHelp(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_commands_help"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.commands_help_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	var sb strings.Builder
	for _, c := range client.CommandList() {
		line := c.Cmd
		if c.Arg != "" {
			line += " " + c.Arg
		}
		sb.WriteString(line)
		sb.WriteString("\n    ")
		sb.WriteString(c.Desc)
		sb.WriteString("\n\n")
	}
	body := widget.NewLabel(strings.TrimRight(sb.String(), "\n"))
	body.Wrapping = fyne.TextWrapWord
	scroll := container.NewVScroll(body)

	top := container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
	)
	return container.NewBorder(top, nil, nil, nil, scroll)
}
