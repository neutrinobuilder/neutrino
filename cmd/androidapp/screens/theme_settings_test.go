package screens

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2/theme"
)

func TestForcedVariantThemeIgnoresRequestedVariant(t *testing.T) {
	base := theme.DefaultTheme()
	forcedDark := forcedVariantTheme{Theme: base, variant: theme.VariantDark}

	// Even when light is asked for explicitly, it must return the color of the
	// FORCED (dark) variant.
	got := forcedDark.Color(theme.ColorNameBackground, theme.VariantLight)
	want := base.Color(theme.ColorNameBackground, theme.VariantDark)
	if got != want {
		t.Errorf("forcedVariantTheme did not ignore the requested variant: got %v, want %v", got, want)
	}
}

func TestColorFixesThemeCustomTokens(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: base, dark: false}
	dark := colorFixesTheme{Theme: base, dark: true}

	if light.Color(colorNameCyan, theme.VariantLight) == dark.Color(colorNameCyan, theme.VariantDark) {
		t.Error("the custom cyan must differ between light and dark theme")
	}
	if light.Color(colorNameMeta, theme.VariantLight) == dark.Color(colorNameMeta, theme.VariantDark) {
		t.Error("the custom 'meta' gray must differ between light and dark theme")
	}
}

func TestColorFixesThemeButtonContrastFixedInBothThemes(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: base, dark: false}
	dark := colorFixesTheme{Theme: base, dark: true}

	// The override exists because Fyne's default button color has too little
	// contrast: ours must differ from the native one in BOTH themes.
	if light.Color(theme.ColorNameButton, theme.VariantLight) == base.Color(theme.ColorNameButton, theme.VariantLight) {
		t.Error("the light theme must fix the button color, not reuse the native one")
	}
	if dark.Color(theme.ColorNameButton, theme.VariantDark) == base.Color(theme.ColorNameButton, theme.VariantDark) {
		t.Error("the dark theme must fix the button color, not reuse the native one")
	}
	// Menu and overlay reuse the button color on purpose.
	if light.Color(theme.ColorNameMenuBackground, theme.VariantLight) != light.Color(theme.ColorNameButton, theme.VariantLight) {
		t.Error("ColorNameMenuBackground must reuse the same color as ColorNameButton")
	}
	if light.Color(theme.ColorNameOverlayBackground, theme.VariantLight) != light.Color(theme.ColorNameButton, theme.VariantLight) {
		t.Error("ColorNameOverlayBackground must reuse the same color as ColorNameButton")
	}
}

func TestColorFixesThemeInputBorderFixedInBothThemes(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: base, dark: false}
	dark := colorFixesTheme{Theme: base, dark: true}

	if light.Color(theme.ColorNameInputBorder, theme.VariantLight) == base.Color(theme.ColorNameInputBorder, theme.VariantLight) {
		t.Error("the light theme must fix inputBorder")
	}
	if dark.Color(theme.ColorNameInputBorder, theme.VariantDark) == base.Color(theme.ColorNameInputBorder, theme.VariantDark) {
		t.Error("the dark theme must fix inputBorder")
	}
}

func TestColorFixesThemeSeparatorOnlyFixedInDark(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: base, dark: false}
	dark := colorFixesTheme{Theme: base, dark: true}

	if light.Color(theme.ColorNameSeparator, theme.VariantLight) != base.Color(theme.ColorNameSeparator, theme.VariantLight) {
		t.Error("the light theme separator must not be touched (only the dark one needs the fix)")
	}
	if dark.Color(theme.ColorNameSeparator, theme.VariantDark) == base.Color(theme.ColorNameSeparator, theme.VariantDark) {
		t.Error("the dark theme separator must be fixed")
	}
}

func TestColorFixesThemeFallsBackForUnrelatedTokens(t *testing.T) {
	base := theme.DefaultTheme()
	c := colorFixesTheme{Theme: base}
	got := c.Color(theme.ColorNameForeground, theme.VariantLight)
	want := base.Color(theme.ColorNameForeground, theme.VariantLight)
	if got != want {
		t.Error("a token not intercepted must fall back to the unchanged base theme")
	}
}

func TestColorFixesThemeCustomTokensIgnoreRequestedVariant(t *testing.T) {
	base := theme.DefaultTheme()
	// c.dark is the ONLY source of truth for the custom colors, never the
	// variant passed to Color(): ApplyTheme forces a variant for BOTH modes
	// (see forcedVariantTheme), so the system variant Fyne passes here does
	// not matter. On a phone in system dark mode, "Standard" must still show
	// the light theme.
	light := colorFixesTheme{Theme: base, dark: false}
	if got, want := light.Color(theme.ColorNameButton, theme.VariantDark), light.Color(theme.ColorNameButton, theme.VariantLight); got != want {
		t.Error("the custom button color must not depend on the requested variant when dark=false")
	}
	dark := colorFixesTheme{Theme: base, dark: true}
	if got, want := dark.Color(theme.ColorNameButton, theme.VariantLight), dark.Color(theme.ColorNameButton, theme.VariantDark); got != want {
		t.Error("the custom button color must not depend on the requested variant when dark=true")
	}
}

// TestLightThemeBackgroundAndYellow: in light, a gray page with white
// input fields and a darker yellow than in dark; dark keeps Fyne's
// background.
func TestLightThemeBackgroundAndYellow(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantLight}}
	dark := colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantDark}, dark: true}
	if light.Color(theme.ColorNameBackground, theme.VariantLight) == base.Color(theme.ColorNameBackground, theme.VariantLight) {
		t.Error("light background still Fyne's white")
	}
	if light.Color(theme.ColorNameInputBackground, theme.VariantLight) == light.Color(theme.ColorNameBackground, theme.VariantLight) {
		t.Error("light input fields same color as the page")
	}
	if light.Color(theme.ColorNameButton, theme.VariantLight) == light.Color(theme.ColorNameBackground, theme.VariantLight) {
		t.Error("light buttons same color as the page")
	}
	if light.Color(theme.ColorNameWarning, theme.VariantLight) == dark.Color(theme.ColorNameWarning, theme.VariantDark) {
		t.Error("light yellow must be darker than the dark theme's")
	}
	if dark.Color(theme.ColorNameBackground, theme.VariantDark) != base.Color(theme.ColorNameBackground, theme.VariantDark) {
		t.Error("dark background must not change")
	}
}

// TestDotIconsFollowTheTheme: the button dots take the theme's colors, so
// the light theme's darker yellow reaches them.
func TestDotIconsFollowTheTheme(t *testing.T) {
	h := newUIHarness(t)
	var light, dark string
	h.ui(func() {
		ApplyTheme(h.app, "standard")
		light = string(alertDotIcon().Content())
		ApplyTheme(h.app, "dark")
		dark = string(alertDotIcon().Content())
		ApplyTheme(h.app, "standard")
	})
	if light == dark {
		t.Fatal("the yellow dot is the same in the light and dark theme")
	}
	if !strings.Contains(light, "#c9a800") {
		t.Fatalf("light theme dot: %s, want the theme's dark yellow #c9a800", light)
	}
}

// TestLightThemeDarkGreen: on the light gray background the green is the
// dark one; the dark theme keeps Fyne's green.
func TestLightThemeDarkGreen(t *testing.T) {
	base := theme.DefaultTheme()
	light := colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantLight}}
	dark := colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantDark}, dark: true}
	r, g, b, _ := light.Color(theme.ColorNameSuccess, theme.VariantLight).RGBA()
	if r>>8 != 0x2e || g>>8 != 0x7d || b>>8 != 0x32 {
		t.Errorf("light green = #%02x%02x%02x, want #2e7d32", r>>8, g>>8, b>>8)
	}
	if dark.Color(theme.ColorNameSuccess, theme.VariantDark) != base.Color(theme.ColorNameSuccess, theme.VariantDark) {
		t.Error("dark green must not change")
	}
}
