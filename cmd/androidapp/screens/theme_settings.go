package screens

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/internal/i18n"
)

// forcedVariantTheme ignores the system variant preference (light/dark)
// and always forces a fixed one, the way Fyne recommends
// (theme.DarkTheme()/LightTheme() are deprecated because they "ignore the
// user preference": here the app has its own manual toggle and must not
// follow the system).
type forcedVariantTheme struct {
	fyne.Theme
	variant fyne.ThemeVariant
}

func (f forcedVariantTheme) Color(name fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	return f.Theme.Color(name, f.variant)
}

// colorFixesTheme fixes these colors of Fyne's default theme:
//
//   - "warning": Material orange (#ff9800, colorLightWarning/
//     colorDarkWarning in fyne.io/fyne/v2/theme/color.go) replaced by a
//     real yellow, darker in light. Used by the 3-state Tor indicator in
//     the shell (torIconResource: red/yellow/green) and any
//     NewWarningThemedResource.
//   - "background" and "inputBackground", ONLY in light: a light gray page
//     instead of pure white, white input fields on it.
//   - "button": the default background has very little contrast with the
//     page (#f5f5f5 on #ffffff in light, #28292e on #17171a in dark), so a
//     button looked like flat clickable text.
//   - "inputBorder", in BOTH themes: the defaults (#39393a on #171718 in
//     dark, #e3e3e3 on white in light) are almost invisible. The same token
//     is used by our buttons' outline (buttonlayout.go: themedBorder) and by
//     the native widget.Check icon (fyne/widget/check.go: updateResource,
//     "res.ColorName = theme.ColorNameInputBorder" when unchecked): an empty
//     checkbox (widget.NewCheck("", ...), as in contacts.go) has no other
//     visible part.
//   - "separator", ONLY in dark (#000000, colorDarkSeparator, pure black
//     on #171718). The same token is used by every widget.NewSeparator()
//     (including the one between navRow and outlet in shell.go) and by our
//     navSeparator (buttonlayout.go, the vertical divider between fixed
//     buttons and open rooms); both read the color from the current theme
//     at every change (see their Refresh()), so this fixes both.
//
// dark is explicit (set by ApplyTheme), not derived from the variant
// passed to Color(): when this wrapper wraps forcedVariantTheme, Fyne may
// still call Color() with the SYSTEM variant, not the forced one, and
// deriving light/dark from it would give the wrong color.
// colorNameCyan is a custom color token (Fyne has no native one). Used
// ONLY for our own sender name in room messages (room_tab.go:
// chatLineSegments), to match the cyan (ANSI 14, stylePeerMsg) the desktop
// uses there (tui.go: chatLine.render, "cyan for our own name, green for
// the others"). An unknown fyne.ThemeColorName ALWAYS resolves to
// color.Transparent (fyne.io/fyne/v2/theme/theme.go: lightPaletteColorNamed/
// darkPaletteColorNamed), invisible text rather than a fallback color, so it
// is handled explicitly here, not left to c.Theme.Color(name, variant)
// below.
const colorNameCyan fyne.ThemeColorName = "neutrinoCyan"

// colorNameMeta is the second custom token, matching the desktop's neutral
// gray (styleMeta, ANSI 8): time, system text, missing or valid identity
// tag, "no confirmation" ACK indicator, name of a member who left on
// purpose, declined or was banned (room.MemberLeft, see room_tab.go). Not
// Fyne's native LowImportance (widget.Label{Importance: LowImportance}),
// which resolves to a gray too light to read on the Standard theme. A gray
// chosen by hand, with the same contrast criterion as inputBorder/separator
// above.
const colorNameMeta fyne.ThemeColorName = "neutrinoMeta"

type colorFixesTheme struct {
	fyne.Theme
	dark bool
}

func (c colorFixesTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	// c.dark alone is enough, without looking at variant: BOTH modes (see
	// ApplyTheme) always force an explicit variant through forcedVariantTheme,
	// ignoring the phone's SYSTEM preference, so c.dark is always the user's
	// explicit choice.
	isDark := c.dark
	switch name {
	case colorNameCyan:
		if isDark {
			return color.NRGBA{R: 0x4d, G: 0xd0, B: 0xe1, A: 0xff} // light cyan (Material Cyan 300), readable on a dark background
		}
		return color.NRGBA{R: 0x00, G: 0x83, B: 0x8f, A: 0xff} // dark cyan (Material Cyan 800), readable on a light background
	case colorNameMeta:
		if isDark {
			return color.NRGBA{R: 0x9a, G: 0xa0, B: 0xa6, A: 0xff} // light grey (Google grey 500), readable on a dark background
		}
		return color.NRGBA{R: 0x5f, G: 0x63, B: 0x68, A: 0xff} // dark grey (Google grey 700), readable on a light background
	case theme.ColorNameWarning:
		if isDark {
			return color.NRGBA{R: 0xfd, G: 0xd8, B: 0x35, A: 0xff}
		}
		return color.NRGBA{R: 0xc9, G: 0xa8, B: 0x00, A: 0xff} // dark yellow, readable on the light background
	case theme.ColorNameSuccess:
		if !isDark {
			return color.NRGBA{R: 0x2e, G: 0x7d, B: 0x32, A: 0xff} // dark green (Material Green 800), readable on the light background
		}
	// Light page background: a mid-light gray, never near white, which
	// on a phone screen reads as glaring and hides light colors; buttons,
	// menus and dialogs are lighter than the page (below), input fields
	// white.
	case theme.ColorNameBackground:
		if !isDark {
			return color.NRGBA{R: 0xd8, G: 0xd8, B: 0xd8, A: 0xff}
		}
	case theme.ColorNameInputBackground:
		if !isDark {
			return color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
		}
	// ColorNameMenuBackground/ColorNameOverlayBackground: same problem as the
	// button above, worse. By default (fyne/theme/color.go) the "⋮" menu
	// (widget/menu.go, a canvas.Rectangle with FillColor and Shadow only, no
	// StrokeColor from the theme) and every dialog (dialog/base.go, same
	// scheme) rely ONLY on the shadow to stand out; in light
	// colorLightOverlayBackground is #ffffff, IDENTICAL to colorLightBackground,
	// so a dialog is invisible unless the shadow is drawn well (weak or absent
	// on some mobile renderers). Fyne exposes no stroke for these two
	// rectangles through the theme, so the only lever from here is a clear
	// background contrast, the same color already used for the button.
	case theme.ColorNameButton, theme.ColorNameMenuBackground, theme.ColorNameOverlayBackground:
		if isDark {
			return color.NRGBA{R: 0x3a, G: 0x3b, B: 0x42, A: 0xff}
		}
		return color.NRGBA{R: 0xf2, G: 0xf2, B: 0xf2, A: 0xff}
	case theme.ColorNameInputBorder:
		if isDark {
			return color.NRGBA{R: 0x70, G: 0x70, B: 0x76, A: 0xff}
		}
		return color.NRGBA{R: 0x9a, G: 0x9a, B: 0x9a, A: 0xff}
	case theme.ColorNameSeparator:
		if isDark {
			return color.NRGBA{R: 0x45, G: 0x45, B: 0x4a, A: 0xff}
		}
	}
	return c.Theme.Color(name, variant)
}

// ApplyTheme sets the app's color theme from the saved preference ("dark":
// fixed dark theme; any other value or empty: "standard", fixed light
// theme). Both variants are forced explicitly through forcedVariantTheme,
// so "Standard" stays light on a phone in system dark mode. Called at boot
// (main.go, from the preference in a.Preferences()) and by the toggle
// below; SetTheme redraws the whole UI already on screen, no restart
// needed.
func ApplyTheme(a fyne.App, name string) {
	base := theme.DefaultTheme()
	if name == "dark" {
		a.Settings().SetTheme(colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantDark}, dark: true})
	} else {
		a.Settings().SetTheme(colorFixesTheme{Theme: forcedVariantTheme{Theme: base, variant: theme.VariantLight}})
	}
}

// BuildThemeSettings: manual Standard/Dark choice, reached from Settings
// (app_settings.go).
func BuildThemeSettings(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_theme"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	standardBtn := widget.NewButton(wb(st.Win, i18n.T("android.theme_standard")), func() {
		a.Preferences().SetString("theme", "standard")
		ApplyTheme(a, "standard")
	})
	darkBtn := widget.NewButton(wb(st.Win, i18n.T("android.theme_dark")), func() {
		a.Preferences().SetString("theme", "dark")
		ApplyTheme(a, "dark")
	})
	themeTitle := widget.NewLabel(i18n.T("android.theme_title"))
	themeTitle.Wrapping = fyne.TextWrapWord

	// Page "⋮" menu BEFORE "<", leftmost, as every page reached from Settings.
	return container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		themeTitle,
		hug(standardBtn), hug(darkBtn),
	)
}
