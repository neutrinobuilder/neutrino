package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// BuildWizardLang is the very first screen on first start: it picks the
// language, stored in fyne.App.Preferences() (the mobile equivalent of the
// Lang field of config.json on desktop), before any other translated text
// is shown.
func BuildWizardLang(a fyne.App, st *appstate.State) fyne.CanvasObject {
	title := widget.NewLabel("Neutrino")
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	choose := func(lang i18n.Lang) {
		a.Preferences().SetString("lang", string(lang))
		i18n.SetActive(lang)
		st.Nav.Replace(func() fyne.CanvasObject { return BuildWizardChoice(a, st) })
	}

	// Alphabetical by native name; the prompt is in every language, the
	// same line as chooseLang in cmd/main.go: no language is active yet.
	deBtn := widget.NewButton("Deutsch", func() { choose(i18n.LangDE) })
	enBtn := widget.NewButton("English", func() { choose(i18n.LangEN) })
	esBtn := widget.NewButton("Español", func() { choose(i18n.LangES) })
	frBtn := widget.NewButton("Français", func() { choose(i18n.LangFR) })
	itBtn := widget.NewButton("Italiano", func() { choose(i18n.LangIT) })
	roBtn := widget.NewButton("Română", func() { choose(i18n.LangRO) })
	ruBtn := widget.NewButton("Русский", func() { choose(i18n.LangRU) })

	chooseLabel := widget.NewLabel("Sprache / Language / Idioma / Langue / Lingua / Limbă / Язык")
	chooseLabel.Wrapping = fyne.TextWrapWord

	return container.NewVBox(
		title,
		chooseLabel,
		hug(deBtn),
		hug(enBtn),
		hug(esBtn),
		hug(frBtn),
		hug(itBtn),
		hug(roBtn),
		hug(ruBtn),
	)
}
