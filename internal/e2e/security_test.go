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

//go:build neutrino_agent

package e2e

import (
	"regexp"
	"testing"
	"time"
)

// safetyCodePattern captures a safety code: five groups of eight base62
// characters.
const safetyCodePattern = `([0-9A-Za-z]{8}(?: [0-9A-Za-z]{8}){4})`

// TestSafetyNumberAndVerify: /sec-safety shows the same safety code on
// both sides, by name and through the picker; /sec-verify shows it for
// confirmation, "n" leaves the contact unverified, "y" marks it
// verified, also after a restart; /sec-unverify removes the mark, also
// after a restart.
func TestSafetyNumberAndVerify(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)

	alice.Send("/sec-safety bob")
	aliceCode := alice.WaitScreenMatch(`safety code with bob \(bob\):[\s│]+`+safetyCodePattern, shortWait)[1]
	alice.Key("esc")
	bob.Send("/sec-safety")
	bob.Type("alice")
	bob.Key("enter")
	bobCode := bob.WaitScreenMatch(`safety code with alice \(alice\):[\s│]+`+safetyCodePattern, shortWait)[1]
	bob.Key("esc")
	if aliceCode != bobCode {
		t.Fatalf("safety codes differ: alice sees %q, bob %q", aliceCode, bobCode)
	}

	from := alice.LineCount("Console")
	alice.Send("/sec-verify bob")
	alice.WaitScreen(regexp.QuoteMeta(aliceCode), shortWait)
	alice.WaitScreen(`Do you consider contact bob secure\? \[y/n\]`, shortWait)
	alice.Type("n")
	alice.Wait("Console", `Verification cancelled, the contact remains UNVERIFIED`, from, shortWait)
	if contactOf(t, alice, "bob").Verified {
		t.Fatal("bob verified after answering n")
	}

	from = alice.LineCount("Console")
	alice.Send("/sec-verify")
	alice.Type("bob")
	alice.Key("enter")
	alice.WaitScreen(`Do you consider contact bob secure\? \[y/n\]`, shortWait)
	alice.Type("y")
	alice.Wait("Console", `bob marked as Verified`, from, shortWait)
	alice.Quit()
	alice.Restart()
	if !contactOf(t, alice, "bob").Verified {
		t.Fatal("bob no longer verified after a restart")
	}
	if contactOf(t, bob, "alice").Verified {
		t.Error("alice's verification of bob marked alice verified on bob's side")
	}

	from = alice.LineCount("Console")
	alice.Send("/sec-unverify")
	alice.Type("bob")
	alice.Key("enter")
	alice.Wait("Console", `bob( \(bob\))? is no longer marked as Verified`, from, shortWait)
	from = alice.LineCount("Console")
	alice.Send("/sec-unverify bob")
	alice.Wait("Console", `bob( \(bob\))? is not marked as Verified`, from, shortWait)
	alice.Quit()
	alice.Restart()
	if contactOf(t, alice, "bob").Verified {
		t.Fatal("bob verified again after /sec-unverify and a restart")
	}
}

// TestRotateRootKey: /sec-rotate-key needs the literal confirmation and
// warns that earlier backups stop working; with it alice gets 24 new
// words, asked again in three positions. alice has a single device, so
// her contacts keep the new identity key waiting, alice in danger, until
// each picks it with /sec-verify after the out-of-band verification;
// then rooms in either direction work with valid signatures, also after
// alice restarts, and the address stays the one of alice's device.
func TestRotateRootKey(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	carol := r.Start("carol")
	Pair(alice, bob)
	Pair(alice, carol)
	oldAddr := contactOf(t, bob, "alice").NetAddr

	from := alice.LineCount("Console")
	alice.Send("/sec-rotate-key")
	alice.Wait("Console", "ALL the backups made so far are NO LONGER USABLE.*Type /sec-rotate-key ROTATE to proceed", from, shortWait)

	from = alice.LineCount("Console")
	bobFrom := bob.LineCount("Console")
	carolFrom := carol.LineCount("Console")
	alice.Send("/sec-rotate-key ROTATE")
	alice.WaitScreen(`The 24 new words of your identity`, shortWait)
	words := map[string]string{}
	for _, m := range regexp.MustCompile(`(\d+)\. ([a-z]+)`).FindAllStringSubmatch(alice.Screen(), -1) {
		words[m[1]] = m[2]
	}
	if len(words) != 24 {
		t.Fatalf("%d words on screen:\n%s", len(words), alice.Screen())
	}
	alice.Key("enter")
	for k := 0; k < 3; k++ {
		n := alice.WaitScreenMatch(`Word number (\d+):`, shortWait)[1]
		if k == 0 {
			alice.Type("wrongword")
			alice.Key("enter")
			alice.Wait("Console", `wrong word`, from, shortWait)
		}
		alice.Type(words[n])
		alice.Key("enter")
		time.Sleep(200 * time.Millisecond)
	}
	alice.Wait("Console", `identity key replaced`, from, shortWait)
	alice.WaitScreen(`The 24 words are NEW and earlier backups are NO LONGER USABLE`, shortWait)
	alice.Key("esc")

	for _, in := range []*Instance{bob, carol} {
		start := bobFrom
		if in == carol {
			start = carolFrom
		}
		in.Wait("Console", `alice announced a new identity key not confirmed by enough of their devices`, start, longWait)
		in.Send("/sec-verify alice")
		in.WaitScreen(`Code of key 1: `, shortWait)
		in.Key("enter")
		in.Wait("Console", `alice replaced the key of their identity`, start, shortWait)
		if got := contactOf(t, in, "alice").NetAddr; got != oldAddr {
			t.Errorf("%s has alice at %s after the substitution, want %s", in.Name, got, oldAddr)
		}
	}

	exchange := func(host, member *Instance, text string) {
		t.Helper()
		room := OpenRoom(host, member)
		host.Focus(room)
		host.Send(text)
		if got := member.Wait(room, "^"+host.Name+": "+regexp.QuoteMeta(text)+"$", 0, shortWait); got.Sig != "ok" {
			t.Errorf("%s got %s's message with sig %q", member.Name, host.Name, got.Sig)
		}
		// The member's device is shown by the host: after a substitution
		// the host builds that member from its own graph of the identity.
		member.Focus(room)
		member.Send("re: " + text)
		if got := host.Wait(room, "^"+member.Name+": re: "+regexp.QuoteMeta(text)+"$", 0, shortWait); got.Sig != "ok" {
			t.Errorf("%s got %s's message with sig %q", host.Name, member.Name, got.Sig)
		}
		exitRoom(t, member, room)
		exitRoom(t, host, room)
	}
	exchange(alice, bob, "from the new identity")
	exchange(bob, alice, "to the new identity")

	alice.Quit()
	alice.Restart()
	exchange(carol, alice, "after the restart")
}
