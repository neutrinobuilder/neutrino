//go:build !race

package screens

import (
	"fmt"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// paramEntry returns the entry of the advanced settings page for param,
// the field right after its description.
func paramEntry(h *uiHarness, param string) *widget.Entry {
	h.t.Helper()
	desc := flat(i18n.T(config.Param{Name: param}.DescKey()))
	var found *widget.Entry
	h.ui(func() {
		objs := h.objectsOnUI()
		for i, o := range objs {
			if lt, ok := labelOf(o); ok && flat(lt) == desc {
				for _, next := range objs[i+1:] {
					if e, ok := next.(*widget.Entry); ok {
						found = e
						return
					}
				}
			}
		}
	})
	if found == nil {
		h.t.Fatalf("no field for %s; labels %q", param, h.texts())
	}
	return found
}

func sameDuration(a, b string) bool {
	da, errA := time.ParseDuration(a)
	db, errB := time.ParseDuration(b)
	return errA == nil && errB == nil && da == db
}

func storedConfig(t *testing.T, h *uiHarness) config.Config {
	t.Helper()
	s, ok, err := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1")
	if err != nil || !ok {
		t.Fatalf("reopening the keystore: ok=%v err=%v", ok, err)
	}
	raw, err := s.Settings()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Unmarshal(raw, "en")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestAdvancedSettingsSaveInvalidAndReset(t *testing.T) {
	h := newSessionHarness(t)
	def := security.AndroidDefaultConfig().ParamValue("active_interval")
	h.show(BuildAdvancedSettings)

	h.setEntry(paramEntry(h, "active_interval"), "7m")
	h.tap(i18n.T("android.save"))
	if got := storedConfig(t, h).ParamValue("active_interval"); !sameDuration(got, "7m") {
		t.Fatalf("saved active_interval = %q, want 7m", got)
	}

	h.setEntry(paramEntry(h, "active_interval"), "not-a-duration")
	h.tap(i18n.T("android.save"))
	invalid := strings.Split(fmt.Sprintf(i18n.T("tui.cfg_settings_invalid"), "active_interval", "x"), "x")[0]
	if !h.hasText(invalid) {
		t.Fatalf("invalid value: missing error; labels %q", h.texts())
	}
	if got := storedConfig(t, h).ParamValue("active_interval"); !sameDuration(got, "7m") {
		t.Fatalf("an invalid value changed the stored setting to %q", got)
	}

	h.show(BuildAppSettings)
	h.tap(i18n.T("android.reset_defaults_button"))
	h.tap(i18n.T("android.yes"))
	if got := storedConfig(t, h).ParamValue("active_interval"); !sameDuration(got, def) {
		t.Fatalf("after reset active_interval = %q, want the default %q", got, def)
	}
}

// TestSettingsPageAppliesAtOnce: a parameter of the Settings page is saved
// with its own "Apply" or check box, without the advanced page's "Save",
// and the advanced page does not repeat it.
func TestSettingsPageAppliesAtOnce(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildAppSettings)
	e := paramEntry(h, "time_nuke_timeout")
	h.setEntry(e, "3h")
	var apply *widget.Button
	h.ui(func() {
		objs := h.objectsOnUI()
		for i, o := range objs {
			if o == fyne.CanvasObject(e) {
				for _, next := range objs[i+1:] {
					if b, ok := next.(*widget.Button); ok {
						apply = b
						return
					}
				}
			}
		}
	})
	h.tapObj(apply)
	if got := storedConfig(t, h).ParamValue("time_nuke_timeout"); !sameDuration(got, "3h") {
		t.Fatalf("time_nuke_timeout = %q after Apply, want 3h", got)
	}
	h.show(BuildAdvancedSettings)
	for name := range settingsPageParams {
		if h.hasText(i18n.T("settings." + name)) {
			t.Errorf("%s also on the advanced page", name)
		}
	}
}

// TestParamHelpButtons: every parameter of the advanced page has its "?"
// button, and a tap shows the full explanation.
func TestParamHelpButtons(t *testing.T) {
	h := newSessionHarness(t)
	h.show(BuildAdvancedSettings)
	var helps []*widget.Button
	h.ui(func() {
		for _, o := range h.objectsOnUI() {
			if b, ok := o.(*widget.Button); ok && b.Icon != nil && b.Icon.Name() == theme.QuestionIcon().Name() {
				helps = append(helps, b)
			}
		}
	})
	params := androidParams()
	if len(helps) != len(params) {
		t.Fatalf("%d help buttons for %d parameters", len(helps), len(params))
	}
	h.tapObj(helps[0])
	h.waitText(strings.SplitN(i18n.T(params[0].HelpKey()), ".", 2)[0])
}
