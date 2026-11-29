package painter

import (
	"testing"

	"github.com/go-text/typesetting/di"
	"github.com/go-text/typesetting/font"
	"github.com/go-text/typesetting/shaping"
	"golang.org/x/image/math/fixed"

	"fyne.io/fyne/v2/theme"
)

// TestSplitMissingGlyphs: in "a → b" the arrow comes from the symbol
// font, which has no space glyph; the segmenter keeps the following
// space on that font, splitMissingGlyphs moves it to a face that has it.
func TestSplitMissingGlyphs(t *testing.T) {
	text := loadMeasureFont(theme.DefaultTextFont())
	symbol := loadMeasureFont(theme.DefaultSymbolFont())
	faces := &dynamicFontMap{faces: []*font.Face{text, symbol}}
	runes := []rune("a → b")
	in := shaping.Input{Text: runes, RunEnd: len(runes), Direction: di.DirectionLTR, Face: text, Size: fixed.I(16)}

	missing := func(ins []shaping.Input) bool {
		for _, in := range ins {
			for _, r := range in.Text[in.RunStart:in.RunEnd] {
				if _, ok := in.Face.NominalGlyph(r); !ok {
					return true
				}
			}
		}
		return false
	}
	split := (&shaping.Segmenter{}).Split(in, faces)
	if !missing(split) {
		t.Fatal("the segmenter alone left no rune without its glyph: the case under test is gone")
	}
	if got := splitMissingGlyphs(split, faces); missing(got) {
		t.Fatal("a rune is still in a run whose face lacks its glyph")
	}
}
