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
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// publishedAddrs returns the hidden service addresses currently
// published in the run's loopback directory.
func publishedAddrs(t *testing.T, r *Run) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(r.loopDir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".onion") {
			out[e.Name()] = true
		}
	}
	return out
}

// TestDeviceServiceLifecycle: a real identity publishes the device
// service next to its own; moving to the decoy identity withdraws it,
// and logging in as the decoy never publishes it.
func TestDeviceServiceLifecycle(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	before := publishedAddrs(t, r)
	if len(before) != 2 {
		t.Fatalf("published at start: %v, want the identity and the device service", before)
	}

	alice.Send("/sec-nukex")
	waitIdentity(t, alice, decoyName(alice), longWait)
	after := publishedAddrs(t, r)
	var gone []string
	for a := range before {
		if !after[a] {
			gone = append(gone, a)
		}
	}
	if len(gone) != 1 || len(after) != 2 {
		t.Fatalf("after /sec-nukex: before %v, after %v; want only the device service withdrawn and the decoy published", before, after)
	}

	alice.Quit()
	setIdentityPassword(t, alice, identityPassword("alice")+"-duress")
	alice.Restart()
	waitIdentity(t, alice, decoyName(alice), shortWait)
	if got := publishedAddrs(t, r); len(got) != 1 || got[gone[0]] {
		t.Fatalf("decoy login published %v, want only the decoy identity", got)
	}
}

// TestDeviceLabel: /sec-device-label shows this device's name (the one
// chosen at creation), changes it, and the new name survives a restart.
func TestDeviceLabel(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	from := alice.LineCount("Console")
	alice.Send("/sec-device-label")
	alice.Wait("Console", `this device's name: alice-device$`, from, shortWait)
	alice.Send("/sec-device-label laptop")
	alice.Wait("Console", `this device's name set to: laptop$`, from, shortWait)

	alice.Quit()
	alice.Restart()
	from = alice.LineCount("Console")
	alice.Send("/sec-device-label")
	alice.Wait("Console", `this device's name: laptop$`, from, shortWait)
}

// TestDeviceCommandsWithoutSiblings: with no known sibling device,
// /sec-devices and /sec-remote-nuke say an indoor sync is needed first.
func TestDeviceCommandsWithoutSiblings(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	for _, cmd := range []string{"/sec-devices", "/sec-remote-nuke"} {
		from := alice.LineCount("Console")
		alice.Send(cmd)
		alice.Wait("Console", `no known devices, run an indoor sync first \(/sec-indoor-sync\)`, from, shortWait)
	}
}

// indoorSync runs /sec-indoor-sync on two devices of the same identity at
// once and waits until both report it completed.
func indoorSync(t *testing.T, a, b *Instance) {
	t.Helper()
	fromA, fromB := a.LineCount("Console"), b.LineCount("Console")
	a.StartIndoorSync()
	b.StartIndoorSync()
	for _, in := range []*Instance{a, b} {
		from := fromA
		if in == b {
			from = fromB
		}
		in.Wait("Console", `indoor sync completed: contacts and known devices updated`, from, longWait)
	}
}

// TestIndoorSyncAndDevices: two devices of alice's identity, each with a
// contact the other lacks, meet through /sec-indoor-sync: each gets the
// other's contact, and /sec-devices lists the sibling at once; a second
// sync while one is running is refused.
func TestIndoorSyncAndDevices(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	carol := r.Start("carol")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	AddContact(alice2, carol)

	from := alice.LineCount("Console")
	alice.StartIndoorSync()
	alice.Send("/sec-indoor-sync")
	alice.Wait("Console", `indoor sync already in progress`, from, shortWait)
	alice2.StartIndoorSync()
	alice.Wait("Console", `indoor sync completed`, from, longWait)
	alice2.Wait("Console", `indoor sync completed`, 0, longWait)

	alice.WaitContact("carol", func(Contact) bool { return true }, "synced from alice2", shortWait)
	alice2.WaitContact("bob", func(Contact) bool { return true }, "synced from alice", shortWait)

	alice.Send("/sec-devices")
	alice.WaitScreen(`known devices for this identity:[\s│]+alice2-device`, shortWait)
	alice.WaitScreen(`sibling devices of this file:[\s│]+alice2-device ·[0-9a-f]{8}  last seen \d{4}-\d{2}-\d{2}`, shortWait)
	alice.Key("esc")
	alice2.Send("/sec-devices")
	alice2.WaitScreen(`known devices for this identity:[\s│]+alice-device`, shortWait)
	alice2.Key("esc")
}

// TestIdentityUpdate: after an indoor sync, a contact added on one
// device reaches the other through an identity update, with no command.
func TestIdentityUpdate(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	dave := r.Start("dave")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	indoorSync(t, alice, alice2)

	from2 := alice2.LineCount("Console")
	AddContact(alice, dave)
	alice2.WaitContact("dave", func(Contact) bool { return true }, "received in an identity update", 2*longWait)
	alice2.Wait("Console", `identity data updated from device alice-device \(update \d+ of \d{4}-\d{2}-\d{2} \d{2}:\d{2}\)`, from2, shortWait)
}

// TestRemoteNuke: /sec-remote-nuke picks a known sibling and, once
// confirmed, wipes it remotely: the sibling goes on as the decoy
// identity and confirms the destruction back; "n" cancels. Run with
// the original device wiping the one restored from its backup, and the
// other way round.
func TestRemoteNuke(t *testing.T) {
	for _, originalIssues := range []bool{true, false} {
		name := "original wipes sibling"
		if !originalIssues {
			name = "sibling wipes original"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			alice := r.Start("alice")
			bob := r.Start("bob")
			Pair(alice, bob)
			alice2 := r.StartSibling(alice, "alice2")
			indoorSync(t, alice, alice2)
			issuer, target := alice, alice2
			if !originalIssues {
				issuer, target = alice2, alice
			}
			label := target.Name + "-device"

			issuer.Send("/sec-remote-nuke")
			issuer.WaitScreen(`which device do you want to remotely wipe\?`, shortWait)
			issuer.Key("enter")
			issuer.WaitScreen(`Remotely wipe "`+label+`"\? Irreversible action\. \[y/n\]`, shortWait)
			issuer.Type("n")
			time.Sleep(time.Second)
			waitIdentity(t, target, "alice", shortWait)

			from := issuer.LineCount("Console")
			issuer.Send("/sec-remote-nuke")
			issuer.Key("enter")
			issuer.WaitScreen(`Remotely wipe "`+label+`"\?`, shortWait)
			issuer.Type("y")
			issuer.Send(issuer.NetPassword())
			issuer.Wait("Console", `remote_nuke command for `+label+` issued`, from, shortWait)
			waitIdentity(t, target, decoyName(alice), longWait)
			issuer.Wait("Console", `confirmed: target device destroyed`, from, longWait)
		})
	}
}

// TestRemoteNukeRevokesWithTargetOffline: alice2 has its own
// relationship with bob and alice holds its revocation certificates;
// with alice2 switched off, alice's /sec-remote-nuke makes alice revoke
// alice2's relationship toward bob, while alice's own stays valid.
func TestRemoteNukeRevokesWithTargetOffline(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	indoorSync(t, alice, alice2)
	bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 2 }, "two ready devices", longWait)
	indoorSync(t, alice, alice2)
	alice2.Quit()

	from := alice.LineCount("Console")
	alice.Send("/sec-remote-nuke")
	alice.Key("enter")
	alice.WaitScreen(`Remotely wipe "alice2-device"\?`, shortWait)
	alice.Type("y")
	alice.Send(alice.NetPassword())
	alice.Wait("Console", `remote_nuke command for alice2-device issued`, from, shortWait)
	bob.WaitContact("alice", func(c Contact) bool { return c.RevokedDevices == 1 && !c.RelRevoked }, "alice2's relationship revoked", longWait)
}

// TestAlertDone: alice wipes alice2 remotely; the alert stays open
// until alice and alice3 both mark it done with /sec-alert-done, then
// closes on both, without alice2's state; with no open alert left the
// command refuses.
func TestAlertDone(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	alice3 := r.StartSibling(alice, "alice3")
	indoorSync(t, alice, alice2)
	indoorSync(t, alice, alice3)

	from := alice.LineCount("Console")
	alice.Send("/sec-remote-nuke")
	alice.Key("enter")
	alice.WaitScreen(`Remotely wipe "alice2-device"\?`, shortWait)
	alice.Type("y")
	alice.Send(alice.NetPassword())
	alice.Wait("Console", `remote_nuke command for alice2-device issued`, from, shortWait)

	alice.Send("/sec-alert-done")
	alice.WaitScreen(`which alert do you want to mark as done\?[\s\S]*alice2-device · \d{4}-\d{2}-\d{2} \d{2}:\d{2} · 0/2 done`, shortWait)
	alice.Key("enter")
	alice.WaitScreen(`Mark the alert for "alice2-device" as done\? \[y/n\]`, shortWait)
	alice.Type("y")
	alice.Wait("Console", `alert for alice2-device marked as done on this device`, from, shortWait)

	deadline := time.Now().Add(longWait)
	for {
		alice3.Send("/sec-alert-done")
		if strings.Contains(alice3.Screen(), "which alert do you want to mark as done?") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("alice3 never received the alert:\n%s", alice3.Screen())
		}
		time.Sleep(time.Second)
	}
	from3 := alice3.LineCount("Console")
	alice3.Key("enter")
	alice3.WaitScreen(`Mark the alert for "alice2-device" as done\?`, shortWait)
	alice3.Type("y")
	alice3.Wait("Console", `alert for alice2-device marked as done on this device`, from3, shortWait)
	alice3.Wait("Console", `alert for alice2-device closed: every sibling device marked it as done`, from3, longWait)
	alice.Wait("Console", `alert for alice2-device closed: every sibling device marked it as done`, from, longWait)

	from = alice.LineCount("Console")
	alice.Send("/sec-alert-done")
	alice.Wait("Console", `no open alert waiting to be marked as done on this device`, from, shortWait)
}

// TestSiblingDetach: a sibling goes silent past sibling_detach_after;
// the other device is asked whether to detach it, says yes, and the
// silent one leaves both the sibling list and the known devices. Run
// with the restored device going silent, and with the original.
func TestSiblingDetach(t *testing.T) {
	for _, siblingSilent := range []bool{true, false} {
		name := "sibling goes silent"
		if !siblingSilent {
			name = "original goes silent"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			r.Config = map[string]any{"sibling_detach_after": "10s"}
			for k, v := range FastTimers {
				r.Config[k] = v
			}
			alice := r.Start("alice")
			alice2 := r.StartSibling(alice, "alice2")
			indoorSync(t, alice, alice2)
			stays, silent := alice, alice2
			if !siblingSilent {
				stays, silent = alice2, alice
			}
			label := silent.Name + "-device"
			silent.Quit()

			from := stays.LineCount("Console")
			stays.WaitScreen(`"`+label+`" has not been seen since \d{4}-\d{2}-\d{2} \d{2}:\d{2}\. Detach it from your devices\?`, longWait)
			stays.Type("y")
			stays.Send(stays.NetPassword())
			stays.Wait("Console", label+` detached from your devices`, from, shortWait)
			stays.Send("/sec-devices")
			stays.Wait("Console", `no known devices`, from, shortWait)
		})
	}
}

// TestDuressAlarm: a device runs /sec-nukex and goes on as its decoy
// identity, announcing itself with its self-alert; its sibling opens
// the alert and shows its popup, then offers it to /sec-alert-done.
// Run with the restored device destroying itself, and with the
// original.
func TestDuressAlarm(t *testing.T) {
	for _, siblingNukes := range []bool{true, false} {
		name := "sibling destroys itself"
		if !siblingNukes {
			name = "original destroys itself"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			alice := r.Start("alice")
			alice2 := r.StartSibling(alice, "alice2")
			indoorSync(t, alice, alice2)
			told, nuked := alice, alice2
			if !siblingNukes {
				told, nuked = alice2, alice
			}
			label := nuked.Name + "-device"

			from := told.LineCount("Console")
			nuked.Send("/sec-nukex")
			waitIdentity(t, nuked, decoyName(alice), longWait)
			told.Wait("Console", `device `+label+` destroyed its own real identities \(self-destruct or opened under coercion\) and reported it to the network`, from, longWait)
			told.WaitScreen(`SECURITY ALERT FROM THE DEVICE NETWORK[\s\S]*/sec-alert-done`, shortWait)
			told.Key("esc")
			told.Send("/sec-alert-done")
			told.WaitScreen(`which alert do you want to mark as done\?[\s\S]*`+label, shortWait)
			told.Key("esc")
		})
	}
}

// TestNukeRevokedBySibling: a sibling hosts the identity, so a /sec-nukex
// starts no rescue pod; the sibling revokes the destroyed device's
// relationship toward bob, while its own stays valid. Run with the
// original running /sec-nukex, and with the restored device.
func TestNukeRevokedBySibling(t *testing.T) {
	for _, originalNukes := range []bool{true, false} {
		name := "original destroys itself"
		if !originalNukes {
			name = "sibling destroys itself"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			alice := r.Start("alice")
			bob := r.Start("bob")
			Pair(alice, bob)
			alice2 := r.StartSibling(alice, "alice2")
			indoorSync(t, alice, alice2)
			bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 2 }, "two ready devices", longWait)
			indoorSync(t, alice, alice2)
			nuked, survivor := alice, alice2
			if !originalNukes {
				nuked, survivor = alice2, alice
			}

			nuked.Send("/sec-nukex")
			waitIdentity(t, nuked, decoyName(alice), longWait)
			bob.WaitContact("alice", func(c Contact) bool { return c.RevokedDevices == 1 && !c.RelRevoked }, nuked.Name+"'s relationship revoked by "+survivor.Name, longWait)
		})
	}
}

// TestBackupBirthSiblings: alice2 is restored from alice's backup and,
// with no indoor sync, both end up listing each other as siblings; a
// contact added on alice2 then reaches alice in an identity update.
func TestBackupBirthSiblings(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	carol := r.Start("carol")
	alice2 := r.StartSibling(alice, "alice2")

	waitSibling := func(in *Instance, label string) {
		t.Helper()
		deadline := time.Now().Add(longWait)
		for {
			in.Send("/sec-devices")
			screen := in.Screen()
			in.Key("esc")
			if regexp.MustCompile(`sibling devices of this file:[\s│]+` + label + ` ·[0-9a-f]{8}`).MatchString(screen) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never listed %s as a sibling:\n%s", in.Name, label, screen)
			}
			time.Sleep(time.Second)
		}
	}
	waitSibling(alice2, "alice-device")
	waitSibling(alice, "alice2-device")

	AddContact(alice2, carol)
	alice.WaitContact("carol", func(Contact) bool { return true }, "received in an identity update", 2*longWait)
}

// TestSiblingNetworkPropagation: alice syncs with alice2, alice2 with
// alice3; alice never syncs with alice3 but learns it through the
// heartbeat with alice2.
func TestSiblingNetworkPropagation(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	alice3 := r.StartSibling(alice, "alice3")

	from := alice.LineCount("Console")
	alice.StartIndoorSync()
	alice2.StartIndoorSync()
	alice.Wait("Console", `indoor sync completed`, from, longWait)
	alice2.Wait("Console", `indoor sync completed`, 0, longWait)

	from2 := alice2.LineCount("Console")
	alice2.StartIndoorSync()
	alice3.StartIndoorSync()
	alice2.Wait("Console", `indoor sync completed`, from2, longWait)
	alice3.Wait("Console", `indoor sync completed`, 0, longWait)

	deadline := time.Now().Add(longWait)
	for {
		alice.Send("/sec-devices")
		screen := alice.Screen()
		alice.Key("esc")
		if strings.Contains(screen, "alice3-device") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("alice never learned alice3 through alice2:\n%s", screen)
		}
		time.Sleep(time.Second)
	}
}

// TestNetPassword: /sec-net-password changes the device network
// password only with the current one, and only to a password different
// from the identity password; the old one stops working.
func TestNetPassword(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	cur, next := alice.NetPassword(), "net-alice-new"

	from := alice.LineCount("Console")
	alice.Send("/sec-net-password")
	enterSecrets(alice, "wrong", next, next)
	alice.Wait("Console", `wrong device network password`, from, shortWait)
	alice.Send("/sec-net-password")
	enterSecrets(alice, cur, next, "different")
	alice.Wait("Console", `passwords do not match`, from, shortWait)
	alice.Send("/sec-net-password")
	enterSecrets(alice, cur, identityPassword("alice"), identityPassword("alice"))
	alice.Wait("Console", `must differ from the file, identity and decoy passwords`, from, shortWait)

	alice.Send("/sec-net-password")
	enterSecrets(alice, cur, next, next)
	alice.Wait("Console", `device network password changed`, from, shortWait)

	from = alice.LineCount("Console")
	alice.Send("/sec-net-password")
	enterSecrets(alice, cur, cur+"-x", cur+"-x")
	alice.Wait("Console", `wrong device network password`, from, shortWait)
	alice.Send("/sec-net-password")
	enterSecrets(alice, next, cur, cur)
	alice.Wait("Console", `device network password changed`, from, shortWait)
}
