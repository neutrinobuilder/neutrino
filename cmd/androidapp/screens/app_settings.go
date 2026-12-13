package screens

import (
	"fmt"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/netboot"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// settingsPageParams are the parameters set on the Settings page itself,
// each applied as soon as it is changed; BuildAdvancedSettings hides them,
// so every setting lives in one place.
var settingsPageParams = map[string]bool{
	"interface_lock_timeout": true,
	"secure_window":          true,
	"usb_nuke_enabled":       true,
	"time_nuke_timeout":      true,
	"revoke_retry_limit":     true,
}

// BuildAppSettings is the "Settings" page of the "⋮" menu, one section
// per topic: Appearance (theme, language), Lock and privacy (PIN, lock
// now, inactivity lock, window protection), Nuke (timed and USB nuke,
// revoke retries, secure wipe), Identity (passwords, identities, backup,
// key substitution), the button to the devices page, the advanced
// parameters and one reset for everything. The network is chosen on the
// connection page (BuildPreConnect).
func BuildAppSettings(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_app_settings"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.app_settings_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	push := func(build func(fyne.App, *appstate.State) fyne.CanvasObject) func() {
		return func() { st.Nav.Push(func() fyne.CanvasObject { return build(a, st) }) }
	}
	button := func(key string, tapped func()) fyne.CanvasObject {
		return hug(widget.NewButton(wb(st.Win, i18n.T(key)), tapped))
	}
	section := func(key string) fyne.CanvasObject {
		l := wrappedLabel(i18n.T(key))
		l.TextStyle = fyne.TextStyle{Bold: true}
		return container.NewVBox(widget.NewSeparator(), l)
	}

	objs := []fyne.CanvasObject{container.NewHBox(hug(generalPageMenuButton(st)), hug(back)), title}

	objs = append(objs, section("android.settings_section_appearance"),
		button("android.theme_title", push(BuildThemeSettings)),
		button("android.lang_settings_title", push(BuildLangSettings)))

	objs = append(objs, section("android.settings_section_privacy"))
	objs = append(objs, lockControls(a, st)...)
	objs = append(objs, paramSetting(st, "interface_lock_timeout"), paramSetting(st, "secure_window"))

	// The identity's, the decoy's and the device network password, as
	// /sec-passwd.
	objs = append(objs, section("android.settings_section_passwords"),
		button("android.change_password_button", func() { showPasswordChoice(a, st) }))

	objs = append(objs, section("android.settings_section_nuke"),
		paramSetting(st, "usb_nuke_enabled"),
		paramSetting(st, "time_nuke_timeout"),
		paramSetting(st, "revoke_retry_limit"),
		button("android.nuke_title", push(BuildNuke)))

	objs = append(objs, section("android.settings_section_identity"),
		button("android.add_identity_title", push(BuildAddIdentityChoice)),
		button("android.del_identity_title", push(BuildDeleteIdentity)),
		button("android.backup_title", push(BuildBackup)),
		button("android.rotate_key_button", func() { confirmRotateKey(st) }))

	objs = append(objs, widget.NewSeparator(),
		button("android.devices_page_title", push(BuildDevices)),
		button("android.advanced_settings_title", push(BuildAdvancedSettings)))

	objs = append(objs, widget.NewSeparator(),
		button("android.reset_defaults_button", func() {
			showConfirm(i18n.T("android.reset_defaults_button"), i18n.T("android.reset_defaults_confirm_body"), func(ok bool) {
				if !ok {
					return
				}
				if err := resetAllSettings(a, st); err != nil {
					ShowCopyableError(err, st)
					return
				}
				st.Nav.Replace(func() fyne.CanvasObject { return BuildAppSettings(a, st) })
				st.AppendConsoleEvent(i18n.T("android.settings_restart_note"))
			}, st.Win)
		}))
	return container.NewVScroll(container.NewVBox(objs...))
}

// resetAllSettings brings every setting back to its default: language,
// network, theme and every parameter.
func resetAllSettings(a fyne.App, st *appstate.State) error {
	def := security.AndroidDefaultConfig()
	next := st.Config
	for _, p := range config.Params {
		if p.Name == "lang" {
			continue
		}
		_ = next.SetParam(p.Name, def.ParamValue(p.Name))
	}
	next.Net = string(transport.KindTor)
	if err := saveParams(st, next); err != nil {
		return err
	}
	a.Preferences().SetString("lang", "it")
	a.Preferences().SetString("theme", "standard")
	ApplyTheme(a, "standard")
	return nil
}

// saveParams stores next and writes in the Console, as /cfg-settings on
// desktop, one line for each parameter it changes.
func saveParams(st *appstate.State, next config.Config) error {
	prev := st.Config
	if err := netboot.SaveSettings(st, next); err != nil {
		return err
	}
	for _, p := range config.Params {
		if v := next.ParamValue(p.Name); v != prev.ParamValue(p.Name) {
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.cfg_settings_saved"), p.Name, config.ParamDisplay(p, v)))
		}
	}
	return nil
}

// paramSetting is the control of one parameter applied at once: a check
// box saved as soon as it changes, or a field with its "Apply" button and
// a line with the outcome.
func paramSetting(st *appstate.State, name string) fyne.CanvasObject {
	p, _ := config.ParamByName(name)
	desc := i18n.T(p.DescKey())
	status := newAutoHideLabel()
	status.Wrapping = fyne.TextWrapWord
	apply := func(input string) bool {
		next := st.Config
		if err := next.SetParam(name, input); err != nil {
			status.SetText(fmt.Sprintf(i18n.T("tui.cfg_settings_invalid"), name, err))
			return false
		}
		if err := saveParams(st, next); err != nil {
			status.SetText(err.Error())
			return false
		}
		status.SetText(fmt.Sprintf(i18n.T("tui.cfg_settings_saved"), name, config.ParamDisplay(p, next.ParamValue(name))))
		return true
	}
	if p.Kind == config.KindBool {
		c := widget.NewCheck("", nil)
		c.SetChecked(st.Config.ParamValue(name) == "true")
		c.OnChanged = func(on bool) {
			if !apply(strconv.FormatBool(on)) {
				c.SetChecked(st.Config.ParamValue(name) == "true")
			}
		}
		return container.NewVBox(withParamHelp(st, p, newWrappingCheck(desc, c)), status)
	}
	e := widget.NewEntry()
	e.SetText(st.Config.ParamValue(name))
	e.SetPlaceHolder(fmt.Sprintf(i18n.T("tui.cfg_settings_default"), security.AndroidDefaultConfig().ParamValue(name)))
	applyBtn := widget.NewButton(wb(st.Win, i18n.T("android.lock_timeout_apply")), func() {
		if apply(e.Text) {
			e.SetText(st.Config.ParamValue(name))
		}
	})
	return container.NewVBox(withParamHelp(st, p, wrappedLabel(desc)), e, hug(applyBtn), status)
}

// lockControls are the interface lock's state and buttons: one PIN button,
// as the desktop /sec-lock-pin (without a PIN it opens the setup; with one
// it asks whether to replace or remove it; the PIN and its duress variant
// always exist together), and "Lock now". The identity password always
// unlocks; the PIN is an optional extra way to unlock.
func lockControls(a fyne.App, st *appstate.State) []fyne.CanvasObject {
	lockStatus := newAutoHideLabel()
	lockStatus.Wrapping = fyne.TextWrapWord
	lockErr := newAutoHideLabel()
	lockErr.Importance = widget.DangerImportance
	lockErr.Wrapping = fyne.TextWrapWord
	refresh := func() {
		lockErr.SetText("")
		if st.KS.HasLockSecret() {
			lockStatus.SetText(i18n.T("android.lock_status_set"))
			return
		}
		lockStatus.SetText(i18n.T("android.lock_status_unset"))
	}
	refresh()
	pinBtn := widget.NewButton(wb(st.Win, i18n.T("android.lock_pin_button")), func() {
		if !st.KS.HasLockSecret() {
			st.Nav.Push(func() fyne.CanvasObject { return BuildLockSetup(a, st) })
			return
		}
		var d dialog.Dialog
		replace := widget.NewButton(wb(st.Win, i18n.T("tui.lock_pin_choice_replace")), func() {
			d.Hide()
			st.Nav.Push(func() fyne.CanvasObject { return BuildLockSetup(a, st) })
		})
		remove := widget.NewButton(wb(st.Win, i18n.T("tui.lock_pin_choice_remove")), func() {
			d.Hide()
			if err := security.ClearLockSecret(st); err != nil {
				lockErr.SetText(err.Error())
				return
			}
			st.AppendConsoleEvent(i18n.T("tui.lock_pin_removed"))
			refresh()
		})
		cancel := widget.NewButton(wb(st.Win, i18n.T("android.cancel")), func() { d.Hide() })
		d = dialog.NewCustomWithoutButtons(i18n.T("tui.lock_pin_choice_title"),
			container.NewVBox(hug(replace), hug(remove), hug(cancel)), st.Win)
		d.Show()
	})
	lockNowBtn := widget.NewButton(wb(st.Win, i18n.T("android.lock_now_button")), func() {
		st.Lock()
	})
	return []fyne.CanvasObject{lockStatus, hug(pinBtn), hug(lockNowBtn), lockErr}
}

// confirmRotateKey is the substitution of the identity's key, the
// equivalent of /sec-rotate-key: explicit confirmation, then the guided
// steps (startRootSubstitution).
func confirmRotateKey(st *appstate.State) {
	if refuseOffline(st) {
		return
	}
	showConfirm(i18n.T("android.rotate_key_button"), i18n.T("android.rotate_key_confirm_body"), func(ok bool) {
		if ok {
			startRootSubstitution(st)
		}
	}, st.Win)
}
