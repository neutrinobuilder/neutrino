package screens

import (
	"bytes"
	"encoding/json"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"github.com/go-text/typesetting/font"
)

// glyphChain is the font chain Fyne searches for a text style before the
// system fonts (internal/painter/font.go: CachedFontFace).
func glyphChain(t *testing.T, first fyne.Resource, bold bool) []*font.Face {
	t.Helper()
	var faces []*font.Face
	for _, r := range []fyne.Resource{first, theme.DefaultEmojiFont(), theme.DefaultSymbolFont(), theme.DefaultFallbackTextFont(bold)} {
		if r == nil {
			continue
		}
		f, err := font.ParseTTF(bytes.NewReader(r.Content()))
		if err != nil {
			t.Fatalf("%s: %v", r.Name(), err)
		}
		faces = append(faces, f)
	}
	return faces
}

func covered(faces []*font.Face, r rune) bool {
	for _, f := range faces {
		if _, ok := f.NominalGlyph(r); ok {
			return true
		}
	}
	return false
}

// shownRunes returns every non-ASCII rune of the i18n catalog (all
// languages) and of the Go string literals the app can show (this module
// and the shared internal packages), with one place each is used.
func shownRunes(t *testing.T) map[rune]string {
	t.Helper()
	out := map[rune]string{}
	add := func(s, where string) {
		for _, r := range s {
			if r > 127 && r != 0xFFFD {
				if _, ok := out[r]; !ok {
					out[r] = where
				}
			}
		}
	}
	data, err := os.ReadFile("../../../internal/i18n/Neutrino-i18n-data.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		key, _ := e["key"].(string)
		for lang, v := range e {
			if s, ok := v.(string); ok && lang != "key" {
				add(s, "i18n "+key+" "+lang)
			}
		}
	}
	for _, root := range []string{"..", "../../../internal"} {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "third_party" || d.Name() == "e2e") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var s scanner.Scanner
			fset := token.NewFileSet()
			s.Init(fset.AddFile(p, -1, len(src)), src, nil, 0)
			for {
				_, tok, lit := s.Scan()
				if tok == token.EOF {
					break
				}
				if tok == token.STRING || tok == token.CHAR {
					if v, err := strconv.Unquote(lit); err == nil {
						add(v, p)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestBundledFontsCoverShownText: every character the app can show has a
// glyph in the fonts bundled in the APK, for normal, bold and monospace
// text, never depending on the fonts of the device (a missing glyph is
// drawn as a black diamond).
func TestBundledFontsCoverShownText(t *testing.T) {
	chains := map[string][]*font.Face{
		"regular":   glyphChain(t, theme.DefaultTextFont(), false),
		"bold":      glyphChain(t, theme.DefaultTextBoldFont(), true),
		"monospace": glyphChain(t, theme.DefaultTextMonospaceFont(), false),
	}
	for r, where := range shownRunes(t) {
		for style, faces := range chains {
			if !covered(faces, r) {
				t.Errorf("%q (U+%04X, %s) has no glyph in the bundled %s fonts", r, r, where, style)
			}
		}
	}
}
