package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

// paramHelpText is the full explanation of a parameter shown by its "?"
// button: what it does and when to change it, then its default.
func paramHelpText(p config.Param) string {
	def := config.ParamDisplay(p, security.AndroidDefaultConfig().ParamValue(p.Name))
	return i18n.T(p.HelpKey()) + "\n\n" + fmt.Sprintf(i18n.T("tui.cfg_settings_default"), def)
}

// withParamHelp puts the "?" button of parameter p at the right of row
// (its description, or its check box with the description): a tap opens
// the full explanation.
func withParamHelp(st *appstate.State, p config.Param, row fyne.CanvasObject) fyne.CanvasObject {
	btn := widget.NewButtonWithIcon("", theme.QuestionIcon(), func() {
		showHelpDialog(p.Name, paramHelpText(p), st.Win)
	})
	btn.Importance = widget.LowImportance
	return container.NewBorder(nil, nil, nil, btn, row)
}
