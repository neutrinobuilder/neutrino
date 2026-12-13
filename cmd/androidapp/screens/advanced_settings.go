package screens

import (
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

// androidHiddenParams are the parameters of config.Params with no effect
// on Android, left out of the settings page: language (its own page).
var androidHiddenParams = map[string]bool{
	"lang": true,
}

// androidRestartParams are the advanced parameters read only when their
// loop or server starts, so a change applies at the next start of the
// app; every other one is read again at each use and applies at once.
var androidRestartParams = []string{
	"ping_interval", "cleanup_interval", "active_interval", "active_initial_delay",
	"tor_probe_interval", "tor_probe_initial_delay", "self_probe_interval",
	"warmup_interval", "warmup_initial_delay",
}

// androidParams returns the parameters shown on the settings page, in
// config.Params order.
func androidParams() []config.Param {
	var out []config.Param
	for _, p := range config.Params {
		if !androidHiddenParams[p.Name] && !settingsPageParams[p.Name] {
			out = append(out, p)
		}
	}
	return out
}

// BuildAdvancedSettings is the Android equivalent of /cfg-settings: the
// parameters of config.Params grouped and described as on desktop
// (settings.<name>, settings.group_<group>); network and bridges are chosen
// on the connection page (BuildPreConnect). Saved into the keystore's encrypted
// settings section (netboot.SaveSettings), at the next start. The
// parameters set on the Settings page (settingsPageParams) are not
// repeated here, and the reset of every setting is there too.
func BuildAdvancedSettings(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_advanced_settings"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("tui.cfg_settings_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	cfg := st.Config
	def := security.AndroidDefaultConfig()
	note := fmt.Sprintf(i18n.T("android.adv_settings_restart_note"), strings.Join(androidRestartParams, ", "))
	status := wrappedLabel(note)

	section := func(text string) fyne.CanvasObject {
		l := wrappedLabel(text)
		l.TextStyle = fyne.TextStyle{Bold: true}
		return container.NewVBox(widget.NewSeparator(), l)
	}

	params := androidParams()
	entries := make(map[string]*widget.Entry, len(params))
	checks := make(map[string]*widget.Check, len(params))
	objs := []fyne.CanvasObject{container.NewHBox(hug(generalPageMenuButton(st)), hug(back)), title}
	group := ""
	for _, p := range params {
		if p.Group != group {
			group = p.Group
			objs = append(objs, section(i18n.T(config.GroupKey(group))))
		}
		desc := i18n.T(p.DescKey())
		if p.Kind == config.KindBool {
			c := widget.NewCheck("", nil)
			c.SetChecked(cfg.ParamValue(p.Name) == "true")
			checks[p.Name] = c
			objs = append(objs, withParamHelp(st, p, newWrappingCheck(desc, c)))
			continue
		}
		e := widget.NewEntry()
		e.SetText(cfg.ParamValue(p.Name))
		e.SetPlaceHolder(fmt.Sprintf(i18n.T("tui.cfg_settings_default"), def.ParamValue(p.Name)))
		entries[p.Name] = e
		objs = append(objs, container.NewVBox(withParamHelp(st, p, wrappedLabel(desc)), e))
	}

	// save stores next and reports each changed setting with the same line
	// /cfg-settings writes on desktop, in the Console and above the buttons.
	save := func(next config.Config) {
		prev := st.Config
		if err := netboot.SaveSettings(st, next); err != nil {
			ShowCopyableError(err, st)
			return
		}
		var lines []string
		for _, p := range params {
			if v := next.ParamValue(p.Name); v != prev.ParamValue(p.Name) {
				line := fmt.Sprintf(i18n.T("tui.cfg_settings_saved"), p.Name, config.ParamDisplay(p, v))
				st.AppendConsoleEvent(line)
				lines = append(lines, line)
			}
		}
		lines = append(lines, note)
		status.SetText(strings.Join(lines, "\n"))
	}

	saveBtn := widget.NewButton(wb(st.Win, i18n.T("android.save")), func() {
		next := st.Config
		for _, p := range params {
			var input string
			if c, ok := checks[p.Name]; ok {
				input = strconv.FormatBool(c.Checked)
			} else {
				input = entries[p.Name].Text
			}
			if err := next.SetParam(p.Name, input); err != nil {
				status.SetText(fmt.Sprintf(i18n.T("tui.cfg_settings_invalid"), p.Name, err))
				return
			}
		}
		save(next)
	})

	objs = append(objs, widget.NewSeparator(), status, hug(saveBtn))
	return container.NewVScroll(container.NewVBox(objs...))
}
