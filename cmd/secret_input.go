// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"

	"neutrino/internal/i18n"
)

// readSecret reads a password from the terminal one key at a time,
// showing one * per character; Tab shows or hides it in clear, as the
// TUI's password prompts and the app's password fields do. Backspace
// deletes the last character, Ctrl+U the whole line, Ctrl+C ends
// the process, Ctrl+D on an empty line is end of input. A stdin that is
// not a terminal is read as term.ReadPassword does.
func readSecret() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return term.ReadPassword(fd)
	}
	os.Stdout.WriteString("(" + i18n.T("common.secret_reveal_hint") + ") ")
	old, err := term.MakeRaw(fd)
	if err != nil {
		return term.ReadPassword(fd)
	}
	defer term.Restore(fd, old)
	var ed secretEditor
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if n == 0 || err != nil {
			ed.wipe()
			if err == nil {
				err = io.EOF
			}
			return nil, err
		}
		echo, act := ed.feed(b[0])
		os.Stdout.WriteString(echo)
		switch act {
		case secretDone:
			return ed.take(), nil
		case secretEOF:
			ed.wipe()
			return nil, io.EOF
		case secretInterrupt:
			ed.wipe()
			term.Restore(fd, old)
			os.Stdout.WriteString("\n")
			os.Exit(130) // as the default SIGINT of a cooked terminal
		}
	}
}

// secretAction is what a key fed to secretEditor ends with.
type secretAction int

const (
	secretTyping secretAction = iota
	secretDone
	secretEOF
	secretInterrupt
)

// secretEditor is readSecret's line editor, fed one byte at a time; it
// returns what to write on the terminal for each byte.
type secretEditor struct {
	runes  []rune
	reveal bool
	pend   []byte // bytes of an incomplete UTF-8 character
	esc    int    // 1 after ESC, 2 inside a CSI/SS3 sequence (ignored)
}

// shown is how r appears on the terminal.
func (e *secretEditor) shown(r rune) string {
	if e.reveal {
		return string(r)
	}
	return "*"
}

// erase returns the sequence erasing the width of s just written.
func erase(s string) string {
	w := ansi.StringWidth(s)
	return strings.Repeat("\b", w) + strings.Repeat(" ", w) + strings.Repeat("\b", w)
}

// all is the whole secret as currently shown.
func (e *secretEditor) all() string {
	var sb strings.Builder
	for _, r := range e.runes {
		sb.WriteString(e.shown(r))
	}
	return sb.String()
}

func (e *secretEditor) feed(c byte) (echo string, act secretAction) {
	switch e.esc {
	case 1:
		e.esc = 0
		if c == '[' || c == 'O' {
			e.esc = 2
		}
		return "", secretTyping
	case 2:
		if c >= 0x40 && c <= 0x7e {
			e.esc = 0
		}
		return "", secretTyping
	}
	if len(e.pend) > 0 || c >= utf8.RuneSelf {
		e.pend = append(e.pend, c)
		if !utf8.FullRune(e.pend) {
			return "", secretTyping
		}
		r, _ := utf8.DecodeRune(e.pend)
		e.pend = e.pend[:0]
		if r == utf8.RuneError {
			return "", secretTyping
		}
		e.runes = append(e.runes, r)
		return e.shown(r), secretTyping
	}
	switch c {
	case '\r', '\n':
		return "", secretDone
	case 3: // Ctrl+C
		return "", secretInterrupt
	case 4: // Ctrl+D
		if len(e.runes) == 0 {
			return "", secretEOF
		}
		return "", secretTyping
	case 27: // ESC
		e.esc = 1
		return "", secretTyping
	case '\t':
		before := e.all()
		e.reveal = !e.reveal
		return erase(before) + e.all(), secretTyping
	case 127, '\b':
		if len(e.runes) == 0 {
			return "", secretTyping
		}
		last := e.runes[len(e.runes)-1]
		e.runes[len(e.runes)-1] = 0
		e.runes = e.runes[:len(e.runes)-1]
		return erase(e.shown(last)), secretTyping
	case 21: // Ctrl+U
		before := e.all()
		e.wipe()
		return erase(before), secretTyping
	}
	if c < 0x20 {
		return "", secretTyping
	}
	e.runes = append(e.runes, rune(c))
	return e.shown(rune(c)), secretTyping
}

// take returns the secret as bytes and wipes the editor's copy.
func (e *secretEditor) take() []byte {
	out := []byte(string(e.runes))
	e.wipe()
	return out
}

// wipe zeroes the characters typed so far.
func (e *secretEditor) wipe() {
	for i := range e.runes {
		e.runes[i] = 0
	}
	e.runes = e.runes[:0]
	for i := range e.pend {
		e.pend[i] = 0
	}
	e.pend = e.pend[:0]
}
