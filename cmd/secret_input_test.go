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

import "testing"

// feedAll feeds keys to e and returns the terminal echo and the last action.
func feedAll(e *secretEditor, keys string) (string, secretAction) {
	var out string
	act := secretTyping
	for i := 0; i < len(keys); i++ {
		var echo string
		echo, act = e.feed(keys[i])
		out += echo
	}
	return out, act
}

// TestSecretEditor: one * per character, Tab shows the secret in clear
// and hides it again, Backspace deletes a whole character, arrow keys
// are ignored, Enter returns the secret.
func TestSecretEditor(t *testing.T) {
	var e secretEditor
	echo, _ := feedAll(&e, "pà")
	if echo != "**" {
		t.Fatalf("hidden echo = %q, want **", echo)
	}
	echo, _ = feedAll(&e, "\t")
	if echo != "\b\b  \b\bpà" {
		t.Fatalf("reveal echo = %q", echo)
	}
	echo, _ = feedAll(&e, "\x1b[Dx\x7f")
	if echo != "x\b \b" {
		t.Fatalf("arrow+x+backspace echo = %q", echo)
	}
	echo, _ = feedAll(&e, "\t")
	if echo != "\b\b  \b\b**" {
		t.Fatalf("hide echo = %q", echo)
	}
	if _, act := feedAll(&e, "s\r"); act != secretDone {
		t.Fatalf("Enter: action %d", act)
	}
	if got := string(e.take()); got != "pàs" {
		t.Fatalf("secret = %q, want pàs", got)
	}
}

// TestSecretEditorControls: Ctrl+U clears the line, Ctrl+D ends input
// only on an empty line, Ctrl+C interrupts.
func TestSecretEditorControls(t *testing.T) {
	var e secretEditor
	feedAll(&e, "abc")
	if _, act := feedAll(&e, "\x04"); act != secretTyping {
		t.Fatal("Ctrl+D on a non-empty line must be ignored")
	}
	if echo, _ := feedAll(&e, "\x15"); echo != "\b\b\b   \b\b\b" {
		t.Fatalf("Ctrl+U echo = %q", echo)
	}
	if _, act := feedAll(&e, "\x04"); act != secretEOF {
		t.Fatal("Ctrl+D on an empty line must end input")
	}
	if _, act := feedAll(&e, "\x03"); act != secretInterrupt {
		t.Fatal("Ctrl+C must interrupt")
	}
}
