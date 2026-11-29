package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildLangSettings is the mobile equivalent of `neutrino lang`: it picks
// the language saved in Preferences ("lang", same key as wizard_lang.go)
// WITHOUT calling i18n.SetActive at runtime. The app is already on screen
// in the old language, and as on desktop a language change always takes
// effect at the next start.
func BuildLangSettings(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_lang_settings"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.lang_settings_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	currentLabel := widget.NewLabel("")
	currentLabel.Wrapping = fyne.TextWrapWord
	note := widget.NewLabel(i18n.T("android.settings_restart_note"))
	note.Wrapping = fyne.TextWrapWord

	langName := func(l i18n.Lang) string {
		switch l {
		case i18n.LangEN:
			return "English"
		case i18n.LangFR:
			return "Français"
		case i18n.LangDE:
			return "Deutsch"
		case i18n.LangES:
			return "Español"
		case i18n.LangRO:
			return "Română"
		case i18n.LangRU:
			return "Русский"
		default:
			return "Italiano"
		}
	}
	refresh := func() {
		current := i18n.ParseLang(a.Preferences().StringWithFallback("lang", string(i18n.LangIT)))
		currentLabel.SetText(fmt.Sprintf(i18n.T("android.lang_current"), langName(current)))
	}
	refresh()

	choose := func(lang i18n.Lang) {
		a.Preferences().SetString("lang", string(lang))
		refresh()
	}
	// Language names are NOT translated (same rule as wizard_lang.go): each
	// language shows its own name in itself, not through i18n.T.
	// Alphabetical by native name, as wizard_lang.go.
	deBtn := widget.NewButton("Deutsch", func() { choose(i18n.LangDE) })
	enBtn := widget.NewButton("English", func() { choose(i18n.LangEN) })
	esBtn := widget.NewButton("Español", func() { choose(i18n.LangES) })
	frBtn := widget.NewButton("Français", func() { choose(i18n.LangFR) })
	itBtn := widget.NewButton("Italiano", func() { choose(i18n.LangIT) })
	roBtn := widget.NewButton("Română", func() { choose(i18n.LangRO) })
	ruBtn := widget.NewButton("Русский", func() { choose(i18n.LangRU) })

	return container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		currentLabel,
		hug(deBtn), hug(enBtn), hug(esBtn), hug(frBtn), hug(itBtn), hug(roBtn), hug(ruBtn),
		note,
	)
}
