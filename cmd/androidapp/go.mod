module neutrino/androidapp

go 1.26.2

require (
	neutrino v0.0.0-00010101000000-000000000000
	fyne.io/fyne/v2 v2.8.0
	github.com/cloudflare/circl v1.6.4
	github.com/coder/websocket v1.8.14
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	golang.org/x/crypto v0.54.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	fyne.io/systray v1.12.2 // indirect
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/FyshOS/fancyfs v0.0.1 // indirect
	github.com/andybalholm/brotli v1.1.1 // indirect
	github.com/anthonynsimon/bild v0.14.0 // indirect
	github.com/awnumar/memcall v0.4.0 // indirect
	github.com/awnumar/memguard v0.23.0 // indirect
	github.com/blackjack/webcam v0.6.1 // indirect
	github.com/clipperhouse/stringish v0.1.1 // indirect
	github.com/clipperhouse/uax29/v2 v2.5.0 // indirect
	github.com/cretz/bine v0.2.0 // indirect
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/dchest/siphash v1.2.3 // indirect
	github.com/fredbi/uri v1.1.1 // indirect
	github.com/fsnotify/fsnotify v1.9.0 // indirect
	github.com/fyne-io/gl-js v0.2.1-0.20260315212741-029c47fd27e8 // indirect
	github.com/fyne-io/glfw-js v0.4.0 // indirect
	github.com/fyne-io/image v0.1.1 // indirect
	github.com/fyne-io/oksvg v0.2.0 // indirect
	github.com/go-gl/gl v0.0.0-20260331235117-4566fea9a276 // indirect
	github.com/go-gl/glfw/v3.4/glfw v0.1.0-pre.1.0.20260707082822-2a407d02d01a // indirect
	github.com/go-text/render v0.2.1 // indirect
	github.com/go-text/typesetting v0.3.4 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hack-pad/go-indexeddb v0.3.2 // indirect
	github.com/hack-pad/safejs v0.1.0 // indirect
	github.com/jeandeaual/go-locale v0.0.0-20250612000132-0ef82f21eade // indirect
	github.com/jsummers/gobmp v0.0.0-20230614200233-a9de23ed2e25 // indirect
	github.com/klauspost/compress v1.17.11 // indirect
	github.com/makiuchi-d/gozxing v0.1.1 // indirect
	github.com/mattn/go-runewidth v0.0.24 // indirect
	github.com/nfnt/resize v0.0.0-20180221191011-83c6a9932646 // indirect
	github.com/nicksnyder/go-i18n/v2 v2.5.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/refraction-networking/utls v1.6.7 // indirect
	github.com/rymdport/portal v0.4.2 // indirect
	github.com/srwiley/oksvg v0.0.0-20221011165216-be6e8873101c // indirect
	github.com/srwiley/rasterx v0.0.0-20220730225603-2ab79fcdd4ef // indirect
	github.com/stretchr/testify v1.11.1 // indirect
	github.com/tyler-smith/go-bip39 v1.1.0 // indirect
	github.com/ulikunitz/xz v0.5.16 // indirect
	github.com/yuin/goldmark v1.8.2 // indirect
	gitlab.com/yawning/edwards25519-extra v0.0.0-20231005122941-2149dcafc266 // indirect
	gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib v1.6.0 // indirect
	gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird v0.0.0-20260312101154-fc105a03c0e0 // indirect
	gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel v0.0.3 // indirect
	golang.org/x/image v0.24.0 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/xerrors v0.0.0-20200804184101-5ec99f83aff1 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace neutrino => ../..

// Local copy of fyne.io/fyne/v2@v2.8.0 with nine changes. In
// internal/driver/mobile/app/GoNativeActivity.java: updateLayout() measures
// the soft keyboard with getWindowVisibleDisplayFrame() instead of
// WindowInsets.getSystemWindowInsetBottom(), deprecated since Android 11
// (API 30) and on many devices not including the keyboard height, and the
// layout is also refreshed on every WindowInsets dispatch. Fyne resizes the
// window content on its own once it receives the right inset
// (InteractiveArea, mobile/canvas.go: sizeContent), so a field near the
// bottom of the screen stays above the open keyboard. To be carried over by
// hand on every fyne.io/fyne/v2 update while upstream lacks it
// (fyne-io/fyne#566). In theme/bundled-fonts.go, theme/font.go and
// internal/painter/font.go: DejaVu Sans (regular and bold) is bundled and
// searched after the text, emoji and symbol fonts and before the system
// fonts (theme.DefaultFallbackTextFont), so symbols missing from Noto Sans
// (arrows, box drawing, geometric shapes, check marks) never depend on the
// device; screens.TestBundledFontsCoverShownText checks every character
// the app can show. In internal/driver/mobile/file.go: ShowFileSavePicker
// wraps the chosen path with nativeURI, as ShowFileOpenPicker does, so
// URI().Name() of a content:// document is its display name (the file name)
// instead of the last path segment (the provider's document id). In
// internal/painter/font.go: walkString moves every rune its run's face
// lacks to a run of its own (splitMissingGlyphs): the segmenter keeps a
// space on the previous run's face, so a space after a symbol taken from
// the symbol font, which has no space glyph, was drawn as the missing
// glyph ("→ " shown as "→�"); TestSplitMissingGlyphs, run inside the
// patched module. In internal/driver/mobile/canvas.go: a mostly vertical
// drag that starts on a widget that can take the focus and did not have
// it before the touch (a text field), or on a focused single-line text
// field (Entry.PassesVerticalDrag), goes to the innermost vertical scroll
// outside that widget (scrollInsteadOfTextDrag, tapTarget) instead of the
// field's text selection or its own scroll, and gives back the focus the
// field may have taken on touch (focusBeforeTap); in widget/entry.go the
// entry takes the focus, and opens the keyboard, on TouchUp instead of
// TouchDown, so a touch that becomes a page drag never opens it;
// Test_canvas_VerticalDragOnEntryScrolls,
// Test_canvas_VerticalDragOnFocusedEntry,
// Test_canvas_VerticalDragOnInnerScrollScrolls (tag mobile) and
// TestEntry_TouchFocusOnRelease. In
// internal/driver/mobile/app/android.go, keyboard.go and driver.go:
// onWindowFocusChanged sends a WindowFocusEvent and, when the window gets
// the focus back, the driver shows the keyboard again for the focused
// field: a window on top that does not replace the app's own (the system
// notification permission request at the first launch) hid it with no
// lifecycle change, leaving a focused field that could not be typed into.
// In internal/driver/mobile/app/GoNativeActivity.java: the document pickers
// start directly instead of through Intent.createChooser, a dialog a touch
// outside dismissed; every text field asks the keyboard not to learn what
// is typed (IME_FLAG_NO_PERSONALIZED_LEARNING); the window starts with
// FLAG_SECURE and setSecureWindow turns it off or on (setting
// secure_window, package securewindow). The fyne command of the build image
// embeds its own compiled GoNativeActivity: inject_jnilibs.sh compiles this
// copy's Java into the APK's classes.dex instead, so the Java changes above
// reach the app.
replace fyne.io/fyne/v2 => ./third_party/fyne-v2.8.0-patched
