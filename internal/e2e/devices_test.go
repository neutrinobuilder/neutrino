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
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// publishedAddrs returns the hidden service addresses currently
// published by the run's instances, on any network.
func publishedAddrs(t *testing.T, r *Run) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.loopDir, "published"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Name()] = true
	}
	return out
}

// TestDeviceServiceLifecycle: a real identity publishes the device
// service next to its own; moving to the decoy identity withdraws it, a
// second /sec-nukex on the decoy changes nothing, and logging in as the
// decoy never publishes it.
func TestDeviceServiceLifecycle(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	before := waitPublished(t, r, "at start, the identity and the device service", func(m map[string]bool) bool { return len(m) == 2 })

	alice.SendEnding("/sec-nukex")
	waitIdentity(t, alice, decoyName(alice), longWait)
	var gone []string
	waitPublished(t, r, "after /sec-nukex, only the device service withdrawn and the decoy published", func(m map[string]bool) bool {
		gone = gone[:0]
		for a := range before {
			if !m[a] {
				gone = append(gone, a)
			}
		}
		return len(gone) == 1 && len(m) == 2
	})

	// A second trigger on the decoy has nothing left to do: the process
	// goes on unchanged, with the same addresses published.
	alice.SendEnding("/sec-nukex")
	time.Sleep(3 * time.Second)
	waitIdentity(t, alice, decoyName(alice), shortWait)
	if got := publishedAddrs(t, r); len(got) != 2 {
		t.Fatalf("after a second /sec-nukex: published %v, want the same two", got)
	}

	alice.Quit()
	setIdentityPassword(t, alice, identityPassword("alice")+"-duress")
	alice.Restart()
	waitIdentity(t, alice, decoyName(alice), shortWait)
	waitPublished(t, r, "after the decoy login, the decoy identity", func(m map[string]bool) bool { return len(m) == 1 })
	// The device service is never published afterward either.
	time.Sleep(5 * time.Second)
	if got := publishedAddrs(t, r); len(got) != 1 || got[gone[0]] {
		t.Fatalf("decoy login published %v, want only the decoy identity", got)
	}
}

// waitPublished waits until the published addresses satisfy ok, and
// returns them: on Tor and I2P a service is published some time after
// the start.
func waitPublished(t *testing.T, r *Run, what string, ok func(map[string]bool) bool) map[string]bool {
	t.Helper()
	deadline := time.Now().Add(longWait)
	for {
		got := publishedAddrs(t, r)
		if ok(got) {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("published %v, want %s", got, what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestDeviceLabel: /dev-label shows this device's name (the one
// chosen at creation), changes it, and the new name survives a restart.
func TestDeviceLabel(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	from := alice.LineCount("Console")
	alice.Send("/dev-label")
	alice.Wait("Console", `this device's name: alice-device$`, from, shortWait)
	alice.Send("/dev-label laptop")
	alice.Wait("Console", `this device's name set to: laptop$`, from, shortWait)

	alice.Quit()
	alice.Restart()
	from = alice.LineCount("Console")
	alice.Send("/dev-label")
	alice.Wait("Console", `this device's name: laptop$`, from, shortWait)
}

// TestDeviceCommandsWithoutSiblings: with no other device, /dev-list
// shows how a new device enters the network, the case of one device and
// the devices missing, and
// /sec-remote-nuke says an indoor sync is needed first.
func TestDeviceCommandsWithoutSiblings(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")

	alice.Send("/dev-list")
	alice.WaitScreen(`Adding a device:`, shortWait)
	alice.WaitScreen(`/dev-confirm`, shortWait)
	alice.WaitScreen(`recover the identity with the 24 words on a new device`, shortWait)
	alice.WaitScreen(`Devices of this identity:[\s│]+alice-device \(this device\)  valid`, shortWait)
	alice.WaitScreen(`at least 3 devices are needed: 2 missing`, shortWait)
	alice.Key("esc")
	from := alice.LineCount("Console")
	alice.Send("/sec-remote-nuke")
	alice.Wait("Console", `no known devices, run an indoor sync first \(/net-indoor-sync\)`, from, shortWait)
}

// indoorSync runs /net-indoor-sync on two valid devices of the same
// identity at once and waits until both report it completed; while one
// still learns the other's validity or the confirmations of the others
// (device channel, identity updates) the sync is run again.
func indoorSync(t *testing.T, a, b *Instance) {
	t.Helper()
	deadline := time.Now().Add(longWait)
	for {
		fromA, fromB := a.LineCount("Console"), b.LineCount("Console")
		a.StartIndoorSync()
		b.StartIndoorSync()
		ok := true
		for _, in := range []*Instance{a, b} {
			from := fromA
			if in == b {
				from = fromB
			}
			line := in.Wait("Console", `indoor sync completed: contacts and known devices updated|do not hold each other as valid|Neither device is valid yet|is already confirmed by this device|already confirmed this device`, from, longWait)
			if !strings.Contains(line.Text, "indoor sync completed") {
				ok = false
			}
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s and %s never synced as valid devices", a.Name, b.Name)
		}
		time.Sleep(2 * time.Second)
	}
}

// confirmIndoor runs /net-indoor-sync on valid and on fresh, a device to
// confirm: fresh shows its code, valid asks it and confirms fresh with
// it.
func confirmIndoor(t *testing.T, valid, fresh *Instance) {
	t.Helper()
	fromV, fromF := valid.LineCount("Console"), fresh.LineCount("Console")
	valid.StartIndoorSync()
	fresh.StartIndoorSync()
	typeIndoorCode(t, valid, fresh, fromV, fromF)
}

// typeIndoorCode types on valid the code fresh shows in an indoor sync
// both already started, and waits until both report the confirmation
// (the confirmation pop-ups close by themselves: Instance.Send).
func typeIndoorCode(t *testing.T, valid, fresh *Instance, fromV, fromF int) {
	t.Helper()
	code := fresh.WaitScreenMatch(`Confirmation code of this device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	valid.WaitScreen(`Confirmation code shown on the screen of `+fresh.Name+`-device:`, longWait)
	valid.Type(code)
	valid.Key("enter")
	valid.Wait("Console", fresh.Name+`-device confirmed with its code`, fromV, longWait)
	fresh.Wait("Console", `This device was confirmed by the other device`, fromF, longWait)
}

// threeValid waits until /dev-list on each of ins lists the identity's
// three devices valid.
func threeValid(t *testing.T, ins ...*Instance) {
	t.Helper()
	for _, in := range ins {
		waitDevicesPopup(t, in, `Devices of this identity:([\s│]+\S+-device( \(this device\))?  valid`+ownFingerprint+`){3}`)
	}
}

// joinIndoor confirms fresh, a device restored from a backup, with its
// code on each of valids in turn, waits until fresh holds itself valid in
// the identity, then runs a full indoor sync with the first of valids.
func joinIndoor(t *testing.T, fresh *Instance, valids ...*Instance) {
	t.Helper()
	for _, v := range valids {
		confirmIndoor(t, v, fresh)
	}
	waitDevicesPopup(t, fresh, `Devices of this identity:[\s│]+`+fresh.Name+`-device \(this device\)  valid`)
	indoorSync(t, valids[0], fresh)
}

// TestIndoorSyncAndDevices: alice2, restored from alice's backup, tells
// in /dev-list how it gets confirmed; in a first /net-indoor-sync it
// shows its code and alice confirms it with that code (a second sync
// while one is running is refused). Then the two devices, each with a
// contact the other lacks, meet again: each gets the other's contact,
// and /dev-list lists the sibling.
func TestIndoorSyncAndDevices(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	carol := r.Start("carol")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	AddContact(alice2, carol)

	alice2.Send("/dev-list")
	alice2.WaitScreen(`This device is still to confirm\.`, shortWait)
	alice2.Key("esc")
	from, from2 := alice.LineCount("Console"), alice2.LineCount("Console")
	alice.StartIndoorSync()
	alice.Send("/net-indoor-sync")
	alice.Wait("Console", `indoor sync already in progress`, from, shortWait)
	alice2.StartIndoorSync()
	typeIndoorCode(t, alice, alice2, from, from2)
	waitDevicesPopup(t, alice2, `Devices of this identity:[\s│]+alice2-device \(this device\)  valid`)
	indoorSync(t, alice, alice2)

	alice.WaitContact("carol", func(Contact) bool { return true }, "synced from alice2", shortWait)
	alice2.WaitContact("bob", func(Contact) bool { return true }, "synced from alice", shortWait)

	alice.Send("/dev-list")
	alice.WaitScreen(`the other alone is not enough to remove it`, shortWait)
	alice.WaitScreen(`Devices of this identity:[\s│]+alice-device \(this device\)  valid`+ownFingerprint+`[\s│]+alice2-device  valid`, shortWait)
	alice.WaitScreen(`at least 3 devices are needed: 1 missing`, shortWait)
	alice.WaitScreen(`sibling devices of this file:[\s│]+alice2-device ·[0-9a-f]{8}  last seen \d{4}-\d{2}-\d{2}`, shortWait)
	alice.WaitScreen(`Choose a device to tell its state:`, shortWait)
	alice.Key("esc")
	// The popup shows the state at the moment it opens: alice2 learns its
	// own validity from alice's identity update, which on Tor and I2P may
	// still be on its way.
	waitDevicesPopup(t, alice2, `Devices of this identity:[\s│]+alice2-device \(this device\)  valid`+ownFingerprint+`[\s│]+alice-device  valid`)
}

// waitDevicesPopup opens /dev-list on in until its list matches
// pattern, reopening it while the state is still changing.
// ownFingerprint matches the rest of a device's line in /dev-list (its
// confirm status and latest sign of life) and the fingerprint line
// under it.
const ownFingerprint = `[^\n│]*(?:[\s│]+fingerprint: [^\n]*)?`

func waitDevicesPopup(t *testing.T, in *Instance, pattern string) {
	t.Helper()
	re := regexp.MustCompile(pattern)
	deadline := time.Now().Add(longWait)
	for {
		in.Send("/dev-list")
		in.WaitScreen(`Devices of this identity:`, shortWait)
		ok := re.MatchString(in.Screen())
		in.Key("esc")
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: /dev-list never matched %q", in.Name, pattern)
		}
		time.Sleep(2 * time.Second)
	}
}

// TestDeviceConfirm: alice3, restored from alice's backup once alice
// and alice2 are siblings, is confirmed by alice with its code in an
// indoor sync: with the backup's invitation that is alice's endorsement
// only. alice2 confirms it with /dev-confirm: alice3 shows the code, a
// wrong one is refused, the right one with alice2's network password
// confirms it.
func TestDeviceConfirm(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)
	alice3 := r.StartSibling(alice, "alice3")
	confirmIndoor(t, alice, alice3)

	deadline := time.Now().Add(longWait)
	for {
		from := alice2.LineCount("Console")
		alice2.Send("/dev-confirm")
		if strings.Contains(alice2.Screen(), "which device do you want to confirm?") {
			break
		}
		alice2.Wait("Console", `no device to confirm`, from, shortWait)
		if time.Now().After(deadline) {
			t.Fatal("alice3 never appeared on alice2 as a device to confirm")
		}
		time.Sleep(time.Second)
	}
	alice2.WaitScreen(`which device do you want to confirm\?[\s│]+alice3-device`, shortWait)
	alice2.Key("enter")
	code := alice3.WaitScreenMatch(`Confirmation code requested by alice2-device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	alice3.Key("enter")
	alice2.WaitScreen(`Confirmation code shown on the screen of alice3-device:`, shortWait)

	from := alice2.LineCount("Console")
	alice2.Type("AAAAAAAA")
	alice2.Key("enter")
	alice2.Send(alice2.NetPassword())
	alice2.Wait("Console", `wrong confirmation code, type it again`, from, shortWait)
	alice2.Type(code)
	alice2.Key("enter")
	alice2.Send(alice2.NetPassword())
	alice2.Wait("Console", `alice3-device confirmed in your device network`, from, shortWait)

	from = alice2.LineCount("Console")
	alice2.Send("/dev-confirm")
	alice2.Wait("Console", `no device to confirm`, from, shortWait)
}

// devConfirm confirms target on by with /dev-confirm: by waits until
// target is offered, target shows the code, by types it with its
// network password.
func devConfirm(t *testing.T, by, target *Instance) {
	t.Helper()
	deadline := time.Now().Add(longWait)
	for {
		from := by.LineCount("Console")
		by.Send("/dev-confirm")
		if strings.Contains(by.Screen(), "which device do you want to confirm?") {
			break
		}
		by.Wait("Console", `no device to confirm`, from, shortWait)
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared on %s as a device to confirm", target.Name, by.Name)
		}
		time.Sleep(time.Second)
	}
	by.WaitScreen(`which device do you want to confirm\?[\s│]+`+target.Name+`-device`, shortWait)
	by.Key("enter")
	code := target.WaitScreenMatch(`Confirmation code requested by `+by.Name+`-device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	target.Key("enter")
	by.WaitScreen(`Confirmation code shown on the screen of `+target.Name+`-device:`, shortWait)
	from := by.LineCount("Console")
	by.Type(code)
	by.Key("enter")
	by.Send(by.NetPassword())
	by.Wait("Console", target.Name+`-device confirmed`, from, shortWait)
}

// TestDeviceConfirmOldBackup: alice3 is restored from a backup alice
// made before alice2 existed, so it knows only alice. Its sibling card
// reaches alice2, which takes alice3's device as to confirm in the
// identity before alice confirms anything; alice2 and then alice
// confirm it with its code, and alice3 is valid in the identity on all
// three devices.
func TestDeviceConfirmOldBackup(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	old := filepath.Join(r.dir, "backup-alice-old")
	if err := os.CopyFS(old, os.DirFS(filepath.Join(r.dir, "backup-alice"))); err != nil {
		t.Fatal(err)
	}
	joinIndoor(t, alice2, alice)
	alice3 := r.StartRestored(alice, "alice3", map[string]any{"restore_origin_net_password": "pi-alice-net", "restore_from": old})

	devConfirm(t, alice2, alice3)
	waitDevicesPopup(t, alice2, `Devices of this identity:[^\n]*\n(?:[^\n]*\n)*?[\s│]*alice3-device  to confirm`)
	devConfirm(t, alice, alice3)
	waitDevicesPopup(t, alice3, `alice3-device \(this device\)  valid`)
	waitDevicesPopup(t, alice2, `[\s│]alice3-device  valid`)
	waitDevicesPopup(t, alice, `[\s│]alice3-device  valid`)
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
	joinIndoor(t, alice2, alice)

	from2 := alice2.LineCount("Console")
	AddContact(alice, dave)
	alice2.WaitContact("dave", func(Contact) bool { return true }, "received in an identity update", 2*longWait)
	alice2.Wait("Console", `identity data updated from device alice-device \(update \d+ of \d{4}-\d{2}-\d{2} \d{2}:\d{2}\)`, from2, shortWait)
}

// threeSiblings starts alice and two siblings, alice2 and alice3, each
// valid in the network of the others: alice2 is confirmed with its code
// by alice, alice3 by alice and alice2, in indoor syncs.
func threeSiblings(t *testing.T, r *Run) (alice, alice2, alice3 *Instance) {
	t.Helper()
	alice = r.Start("alice")
	alice2 = r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)
	alice3 = r.StartSibling(alice, "alice3")
	joinIndoor(t, alice3, alice, alice2)
	// The confirmations reach every device with the identity updates.
	threeValid(t, alice, alice2, alice3)
	for _, in := range []*Instance{alice, alice2, alice3} {
		deadline := time.Now().Add(longWait)
		for {
			in.Send("/dev-list")
			in.WaitScreen(`sibling devices of this file:`, shortWait)
			pending := strings.Contains(in.Screen(), "to confirm")
			in.Key("esc")
			if !pending {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s still holds a sibling to confirm", in.Name)
			}
			time.Sleep(time.Second)
		}
	}
	return alice, alice2, alice3
}

// cosignOrder confirms on cosigner, with /dev-cosign, the request
// whose text matches what, asked by requester: requester shows the code,
// cosigner types it, then its network password when asked for; done is
// the Console line cosigner reports. popup, when not empty, is the
// pop-up the request opens on cosigner first, closed here.
func cosignOrder(t *testing.T, cosigner, requester *Instance, what string, netPassword bool, popup, done string) {
	t.Helper()
	if popup != "" {
		waitAlertPopup(cosigner, popup)
		cosigner.Key("esc")
	}
	// The removal the requester asked together with the order may open
	// its question at any step: "later" leaves it to the order.
	laterRemoval(cosigner)
	defer func() { cosigner.Interrupt = nil }()
	deadline := time.Now().Add(longWait)
	for {
		from := cosigner.LineCount("Console")
		cosigner.Send("/dev-cosign")
		if strings.Contains(cosigner.Screen(), "which request do you want to confirm?") {
			break
		}
		cosigner.Wait("Console", `no request of your other devices to confirm`, from, shortWait)
		if time.Now().After(deadline) {
			t.Fatalf("the request never reached %s", cosigner.Name)
		}
		time.Sleep(time.Second)
	}
	cosigner.WaitScreen(what, shortWait)
	cosigner.Key("enter")
	code := requester.WaitScreenMatch(`Confirmation code requested by `+cosigner.Name+`-device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	requester.Key("enter")
	cosigner.WaitScreen(`If you asked it from `+requester.Name+`-device, type the code shown on`, shortWait)
	from := cosigner.LineCount("Console")
	cosigner.Type(code)
	cosigner.Key("enter")
	if netPassword {
		cosigner.Send(cosigner.NetPassword())
	}
	cosigner.Wait("Console", done, from, shortWait)
}

// waitAlertPopup waits for the alert pop-up popup on in. The removal
// asked together with the order may arrive first: its question covers
// the pop-up, which shows once the question is closed, so it is answered
// "later".
func waitAlertPopup(in *Instance, popup string) {
	in.t.Helper()
	deadline := time.Now().Add(longWait)
	for {
		m := in.WaitScreenMatch(`(`+popup+`)| asked to remove `, max(time.Until(deadline), time.Second))
		if m[1] != "" {
			return
		}
		in.Answer("Later")
	}
}

// laterRemoval makes in answer "later" to a removal question that opens
// by itself in the middle of a step, and close the alert of the device
// network shown again.
func laterRemoval(in *Instance) {
	in.InterruptOn = ` asked to remove |SECURITY ALERT FROM THE DEVICE NETWORK`
	in.Interrupt = func(in *Instance) {
		if strings.Contains(in.Screen(), " asked to remove ") {
			in.Answer("Later")
			return
		}
		in.Key("esc")
	}
}

// cosignRemoval answers on cosigner the question on a removal asked by
// requester, shown as what, confirming it with the code requester shows.
func cosignRemoval(t *testing.T, cosigner, requester *Instance, what string) {
	t.Helper()
	cosigner.WaitScreen(what, longWait)
	cosigner.Answer("I confirm the removal")
	code := requester.WaitScreenMatch(`Confirmation code requested by `+cosigner.Name+`-device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	requester.Key("enter")
	cosigner.WaitScreen(`Type the code shown on the screen of `+requester.Name+`-device\.`, shortWait)
	from := cosigner.LineCount("Console")
	cosigner.Type(code)
	cosigner.Key("enter")
	cosigner.Wait("Console", `Removal of the device`, from, shortWait)
}

// TestRemoteNuke: /sec-remote-nuke picks a known sibling and, once
// confirmed, asks to wipe it remotely; "n" cancels. The order holds only
// once a third device confirms it with /dev-cosign and the code
// shown on the device that asked: the sibling goes on as the decoy
// identity. Run with the original device wiping the one restored from
// its backup, and the other way round.
func TestRemoteNuke(t *testing.T) {
	for _, originalIssues := range []bool{true, false} {
		name := "original wipes sibling"
		if !originalIssues {
			name = "sibling wipes original"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			alice, alice2, alice3 := threeSiblings(t, r)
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
			issuer.WaitScreen(`Since when is the device `+label+` no longer in your possession\?`, shortWait)
			issuer.Key("enter")
			issuer.Wait("Console", `remote wipe of `+label+` asked`, from, shortWait)
			time.Sleep(2 * time.Second)
			waitIdentity(t, target, "alice", shortWait)

			cosignOrder(t, alice3, issuer, issuer.Name+`-device asks the remote wipe of `+label, true, `SECURITY ALERT FROM THE DEVICE NETWORK`, `confirmed by (enough of your devices, it is carried out|\d of your devices out of 2)`)
			waitIdentity(t, target, decoyName(alice), longWait)
		})
	}
}

// TestRemoteNukeNeedsThreshold: with two devices the network threshold
// of two can never be reached without the target: /sec-remote-nuke says
// so and asks nothing.
func TestRemoteNukeNeedsThreshold(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)

	from := alice.LineCount("Console")
	alice.Send("/sec-remote-nuke")
	alice.Key("enter")
	alice.WaitScreen(`Remotely wipe "alice2-device"\?`, shortWait)
	alice.Type("y")
	alice.Send(alice.NetPassword())
	alice.Wait("Console", `it cannot be done: besides the device concerned you have 1 devices, and 2 have to confirm it`, from, shortWait)
}

// pickDevice selects label in the device picker titled by title.
func pickDevice(t *testing.T, in *Instance, title, label string) {
	t.Helper()
	in.WaitScreen(title, shortWait)
	var order []string
	for _, m := range regexp.MustCompile(`(alice\d?-device)`).FindAllString(strings.SplitN(in.Screen(), "?", 2)[1], -1) {
		if !slices.Contains(order, m) {
			order = append(order, m)
		}
	}
	idx := slices.Index(order, label)
	if idx < 0 {
		t.Fatalf("%s missing from the picker:\n%s", label, in.Screen())
	}
	for k := 0; k < idx; k++ {
		in.Key("down")
	}
	in.Key("enter")
}

// TestDeviceDetach: alice asks with /dev-detach to detach
// alice3; the order holds once alice2 confirms it with
// /dev-cosign and the code shown on alice: alice3 leaves the
// sibling list of both.
func TestDeviceDetach(t *testing.T) {
	r := NewRun(t)
	alice, alice2, _ := threeSiblings(t, r)

	from := alice.LineCount("Console")
	alice.Send("/dev-detach")
	pickDevice(t, alice, `which device do you want to detach from your device network\?`, "alice3-device")
	alice.WaitScreen(`Detach "alice3-device" from your device network\? \[y/n\]`, shortWait)
	alice.Type("y")
	alice.Send(alice.NetPassword())
	alice.Wait("Console", `detach of alice3-device asked`, from, shortWait)

	cosignOrder(t, alice2, alice, `alice-device asks to detach alice3-device from your device network`, true, "", `confirmed by (enough of your devices, it is carried out|\d of your devices out of 2)`)
	for _, in := range []*Instance{alice, alice2} {
		deadline := time.Now().Add(longWait)
		for {
			in.Send("/dev-list")
			screen := in.Screen()
			in.Key("esc")
			// Only the sibling section: the picker below it still lists
			// alice3 among the devices of the identity.
			section := screen
			if _, after, ok := strings.Cut(section, "sibling devices of this file:"); ok {
				section = after
			}
			if before, _, ok := strings.Cut(section, "Choose a device"); ok {
				section = before
			}
			if !strings.Contains(section, "alice3-device ·") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s still lists alice3 as a sibling:\n%s", in.Name, screen)
			}
			time.Sleep(time.Second)
		}
	}
}

// TestAlertDone: alice asks to wipe alice2 remotely; the alert stays
// open until alice and alice3 both mark it done with /sec-alert-done,
// then closes on both, without alice2's state; with no open alert left
// the command refuses.
func TestAlertDone(t *testing.T) {
	r := NewRun(t)
	alice, _, alice3 := threeSiblings(t, r)
	// The removal asked with the order may open its question on alice3
	// before the alert list is asked for.
	laterRemoval(alice3)

	from := alice.LineCount("Console")
	alice.Send("/sec-remote-nuke")
	alice.Key("enter")
	alice.WaitScreen(`Remotely wipe "alice2-device"\?`, shortWait)
	alice.Type("y")
	alice.Send(alice.NetPassword())
	alice.WaitScreen(`Since when is the device alice2-device no longer in your possession\?`, shortWait)
	alice.Key("enter")
	alice.Wait("Console", `remote wipe of alice2-device asked`, from, shortWait)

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

// TestSiblingSilentAndBack: a sibling goes silent past
// sibling_detach_after; the other device reports it as no longer waited
// for and keeps it among its devices, nothing asked; once restarted it
// is back on its own. Run with the restored device going silent, and
// with the original.
func TestSiblingSilentAndBack(t *testing.T) {
	for _, siblingSilent := range []bool{true, false} {
		name := "sibling goes silent"
		if !siblingSilent {
			name = "original goes silent"
		}
		t.Run(name, func(t *testing.T) {
			r := NewRun(t)
			// Over Tor/I2P one heartbeat round can take longer than 10s:
			// a back-and-forth silence would ask about the return twice.
			detach := "10s"
			if e2eNet != "loopback" {
				detach = "2m"
			}
			r.Config = map[string]any{"sibling_detach_after": detach}
			for k, v := range FastTimers {
				r.Config[k] = v
			}
			alice := r.Start("alice")
			alice2 := r.StartSibling(alice, "alice2")
			joinIndoor(t, alice2, alice)
			stays, silent := alice, alice2
			if !siblingSilent {
				stays, silent = alice2, alice
			}
			label := silent.Name + "-device"
			silent.Quit()

			from := stays.LineCount("Console")
			stays.Wait("Console", label+` has given no sign of life since \d{4}-\d{2}-\d{2} \d{2}:\d{2}: no longer waited for until it is back`, from, longWait)
			stays.Send("/dev-list")
			stays.Wait("Console", label, from, shortWait)
			stays.Key("esc")

			from = stays.LineCount("Console")
			silent.Restart()
			stays.Wait("Console", label+` is back`, from, longWait)
			// Back after the silence: its state is asked; "lost or
			// seized" starts that procedure.
			stays.WaitScreen(`The device `+label+` is heard from again after \d+ days of silence`, longWait)
			stays.Answer("lost or seized")
			stays.WaitScreen(`The nuke destroys the device only if the attacker does not know its passwords`, shortWait)
			stays.Key("esc")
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
			joinIndoor(t, alice2, alice)
			told, nuked := alice, alice2
			if !siblingNukes {
				told, nuked = alice2, alice
			}
			label := nuked.Name + "-device"

			from := told.LineCount("Console")
			nuked.SendEnding("/sec-nukex")
			waitIdentity(t, nuked, decoyName(alice), longWait)
			told.Wait("Console", `device `+label+` destroyed its own real identities \(immediate nuke\) and reported it to the network`, from, longWait)
			told.WaitScreen(`SECURITY ALERT FROM THE DEVICE NETWORK[\s\S]*/sec-alert-done`, shortWait)
			told.Key("esc")
			// The identity hosted on the destroyed device is told too.
			told.WaitScreen(`The device `+label+` destroyed itself on`, longWait)
			told.Answer("Ok")
			told.Send("/sec-alert-done")
			told.WaitScreen(`which alert do you want to mark as done\?[\s\S]*`+label, shortWait)
			told.Key("esc")
		})
	}
}

// TestNukeRevokedBySibling: a sibling hosts the identity, so a /sec-nukex
// starts no rescue pod; the sibling revokes the destroyed device toward
// bob, while its own stays valid. Run with the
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
			joinIndoor(t, alice2, alice)
			bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 2 }, "two ready devices", longWait)
			indoorSync(t, alice, alice2)
			nuked, survivor := alice, alice2
			if !originalNukes {
				nuked, survivor = alice2, alice
			}

			nuked.SendEnding("/sec-nukex")
			waitIdentity(t, nuked, decoyName(alice), longWait)
			bob.WaitContact("alice", func(c Contact) bool { return c.RevokedDevices == 1 && !c.AllRevoked }, nuked.Name+" revoked by "+survivor.Name, longWait)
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
			in.Send("/dev-list")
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

// TestSiblingNetworkPropagation: alice confirms alice2 in an indoor
// sync, alice2 confirms alice3; alice never meets alice3 but learns it
// through the heartbeat with alice2.
func TestSiblingNetworkPropagation(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	alice3 := r.StartSibling(alice, "alice3")

	joinIndoor(t, alice2, alice)
	confirmIndoor(t, alice2, alice3)

	deadline := time.Now().Add(longWait)
	for {
		alice.Send("/dev-list")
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

// TestNetPassword: /sec-passwd, network password choice, changes the device network
// password only with the current one, and only to a password different
// from the identity password; the old one stops working.
func TestNetPassword(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	cur, next := alice.NetPassword(), "net-alice-new"

	from := alice.LineCount("Console")
	choosePassword(alice, passwdNet)
	enterSecrets(alice, "wrong", next, next)
	alice.Wait("Console", `wrong device network password`, from, shortWait)
	choosePassword(alice, passwdNet)
	enterSecrets(alice, cur, next, "different")
	alice.Wait("Console", `passwords do not match`, from, shortWait)
	choosePassword(alice, passwdNet)
	enterSecrets(alice, cur, identityPassword("alice"), identityPassword("alice"))
	alice.Wait("Console", `must differ from the file, identity and decoy passwords`, from, shortWait)

	choosePassword(alice, passwdNet)
	enterSecrets(alice, cur, next, next)
	alice.Wait("Console", `device network password changed`, from, shortWait)

	from = alice.LineCount("Console")
	choosePassword(alice, passwdNet)
	enterSecrets(alice, cur, cur+"-x", cur+"-x")
	alice.Wait("Console", `wrong device network password`, from, shortWait)
	choosePassword(alice, passwdNet)
	enterSecrets(alice, next, cur, cur)
	alice.Wait("Console", `device network password changed`, from, shortWait)
}

// TestDeviceRemove: alice asks to remove alice2 as lost or seized with
// /dev-remove; one request of two needed: alice reports it, and
// bob holds alice2 contested.
func TestDeviceRemove(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)
	bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 2 }, "two ready devices", longWait)

	from := alice.LineCount("Console")
	alice.Send("/dev-remove")
	alice.WaitScreen(`which device do you want to remove\?[\s\S]*alice2-device`, shortWait)
	alice.Key("enter")
	alice.WaitScreen(`What is the state of alice2-device\?`, shortWait)
	alice.Key("down")
	alice.Key("down")
	alice.Key("enter")
	// A sibling lost or seized: the remote nuke comes first.
	alice.WaitScreen(`The nuke destroys the device only if the attacker does not know its passwords`, shortWait)
	alice.Key("down")
	alice.Key("enter")
	alice.WaitScreen(`Since when is the device alice2-device no longer in your possession\?`, shortWait)
	alice.Key("enter")
	alice.Wait("Console", `Removal of the device alice2-device for this identity: confirmed by 1 of your devices out of 2\.`, from, shortWait)
	// With no third device the removal cannot complete: replace the key
	// or later.
	alice.WaitScreen(`there are no other devices of this identity\. alice2-device stays valid for the`, shortWait)
	alice.Key("down")
	alice.Key("enter")
	alice.Wait("Console", `When you want to replace the identity's key: /sec-rotate-key ROTATE`, from, shortWait)
	bob.WaitContact("alice", func(c Contact) bool { return c.ContestedDevices == 1 && c.RevokedDevices == 0 }, "alice2 contested", longWait)
}

// TestDeviceRemoveConfirmed: with three devices, alice declares alice3
// lost or seized (no remote nuke, the seizure time proposed), alice2
// confirms the removal from the question with the code shown by
// alice: bob sees alice3 revoked and the other two devices valid.
func TestDeviceRemoveConfirmed(t *testing.T) {
	r := NewRun(t)
	bob := r.Start("bob")
	alice, alice2, _ := threeSiblings(t, r)
	Pair(alice, bob)
	bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 3 }, "three ready devices", 2*longWait)

	from := alice.LineCount("Console")
	alice.Send("/dev-remove")
	alice.WaitScreen(`which device do you want to remove\?[\s\S]*alice3-device`, shortWait)
	for i := 0; i < 3 && !strings.Contains(alice.Screen(), `What is the state of alice3-device?`); i++ {
		if strings.Contains(alice.Screen(), `What is the state of`) {
			alice.Key("esc")
			alice.Send("/dev-remove")
			alice.WaitScreen(`which device do you want to remove\?`, shortWait)
			for k := 0; k <= i; k++ {
				alice.Key("down")
			}
		}
		alice.Key("enter")
		time.Sleep(300 * time.Millisecond)
	}
	alice.WaitScreen(`What is the state of alice3-device\?`, shortWait)
	alice.Key("down")
	alice.Key("down")
	alice.Key("enter")
	alice.WaitScreen(`The nuke destroys the device only if the attacker does not know its passwords`, shortWait)
	alice.Key("down")
	alice.Key("enter")
	alice.WaitScreen(`Since when is the device alice3-device no longer in your possession\?`, shortWait)
	alice.Key("enter")
	alice.Wait("Console", `Removal of the device alice3-device for this identity: confirmed by 1 of your devices out of 2\.`, from, shortWait)

	cosignRemoval(t, alice2, alice, `The device alice-device asked to remove alice3-device as lost or seized\.`)
	bob.WaitContact("alice", func(c Contact) bool { return c.RevokedDevices == 1 && c.ReadyDevices == 2 }, "alice3 revoked, two devices valid", 2*longWait)
}

// TestRefuseSelfRemoval: alice asks to remove alice2 as no longer in
// use, confirmed with the code alice2 shows since it answers; with two
// devices the removal cannot complete, and alice2, which is in the
// user's hands, refuses it: alice sees the refusal.
func TestRefuseSelfRemoval(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)
	bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 2 }, "two ready devices", longWait)

	// alice2's code is asked only once the device channel has heard
	// from it (devicenet.DismissCode): until then alice is asked to type
	// the code or state it is broken, cancelled and tried again.
	codeAsked := regexp.MustCompile(`Confirmation code requested by alice-device:[\s│]+([A-Z2-7]{8})`)
	var code string
	for deadline := time.Now().Add(longWait); code == ""; {
		alice.Send("/dev-remove")
		alice.WaitScreen(`which device do you want to remove\?[\s\S]*alice2-device`, shortWait)
		alice.Key("enter")
		alice.WaitScreen(`What is the state of alice2-device\?`, shortWait)
		alice.Key("down")
		alice.Key("enter")
		// On Tor and I2P the code request takes longer to reach alice2:
		// shortWait is raised there.
		for wait := time.Now().Add(shortWait); time.Now().Before(wait); time.Sleep(200 * time.Millisecond) {
			if m := codeAsked.FindStringSubmatch(alice2.Screen()); m != nil {
				code = m[1]
				break
			}
			if strings.Contains(alice.Screen(), "was last heard from on") {
				break
			}
		}
		if code != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("alice2's code never asked: the device channel never heard from it")
		}
		alice.Answer("Later")
		time.Sleep(3 * time.Second)
	}
	alice2.Key("enter")
	alice.WaitScreen(`Type the code shown on the screen of alice2-device\.`, shortWait)
	alice.Type(code)
	alice.Key("enter")
	alice.WaitScreen(`there are no other devices of this identity\. alice2-device will stop`, shortWait)
	alice.Key("down")
	alice.Key("enter")
	alice2.WaitScreen(`The device alice-device asked the removal of this device`, longWait)
	from := alice2.LineCount("Console")
	alice2.Answer("This device is with me")
	alice2.Wait("Console", `refusal sent to your other devices`, from, shortWait)
	alice.WaitScreen(`The device alice2-device says it is in your possession and refuses the removal`, longWait)
}

// TestRootSubstitutionWithSiblings: alice replaces the identity's key
// with alice2 and alice3 in use, each confirmed by the code it shows;
// both adopt the new root, alice2 confirms the substitution with
// /dev-cosign and the code shown on alice, and bob, with two of
// the three devices he knows confirming it, applies it without an
// out-of-band verification.
func TestRootSubstitutionWithSiblings(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)
	alice3 := r.StartSibling(alice, "alice3")
	joinIndoor(t, alice3, alice, alice2)
	threeValid(t, alice, alice2, alice3)
	bob.WaitContact("alice", func(c Contact) bool { return c.ReadyDevices == 3 }, "three ready devices", 2*longWait)

	from := alice.LineCount("Console")
	bobFrom := bob.LineCount("Console")
	alice.Send("/sec-rotate-key ROTATE")
	alice.WaitScreen(`The 24 new words of your identity`, shortWait)
	words := map[string]string{}
	for _, m := range regexp.MustCompile(`(\d+)\. ([a-z]+)`).FindAllStringSubmatch(alice.Screen(), -1) {
		words[m[1]] = m[2]
	}
	alice.Key("enter")
	for k := 0; k < 3; k++ {
		n := alice.WaitScreenMatch(`Word number (\d+):`, shortWait)[1]
		alice.Type(words[n])
		alice.Key("enter")
		time.Sleep(200 * time.Millisecond)
	}
	for k := 0; k < 2; k++ {
		name := alice.WaitScreenMatch(`State of (alice\d-device):`, shortWait)[1]
		other := alice2
		if name == "alice3-device" {
			other = alice3
		}
		alice.Key("enter")
		code := other.WaitScreenMatch(`Confirmation code requested by alice-device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
		other.Key("enter")
		alice.WaitScreen(`Type the code shown on `+name, shortWait)
		alice.Type(code)
		alice.Key("enter")
	}
	alice.Wait("Console", `identity key replaced`, from, shortWait)
	alice.WaitScreen(`The 24 words are NEW`, shortWait)
	alice.Key("esc")
	bob.Wait("Console", `alice announced a new identity key not confirmed by enough of their devices`, bobFrom, longWait)

	cosignOrder(t, alice2, alice, `alice-device asks to replace the key of your identity`, false, `The 24 words are NEW`, `substitution of the identity key confirmed by this device`)
	bob.Wait("Console", `alice replaced the key of their identity, confirmed by their devices`, bobFrom, 2*longWait)

	room := OpenRoom(alice, bob)
	exchangeMessage(t, alice, bob, room, "under the new key")
	exchangeMessage(t, bob, alice, room, "back to the new key")
}

// TestRestoreAllLost: alice loses her only device and restores the
// identity from the words and the backup, answering that no device is
// left. bob is told a new device of alice asks to be recognized and
// answers with what he knows of alice; alice is then asked the state of
// alice-device: no longer in use, nothing missing, so the key stays and
// alice is shown this device's fingerprint. bob compares it out of band
// with /sec-verify and confirms the device; the room works.
func TestRestoreAllLost(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice.Quit()

	bobFrom := bob.LineCount("Console")
	alice2 := r.StartRestored(alice, "alice2", map[string]any{"restore_all_lost": true})
	bob.Wait("Console", `alice: a new device, not confirmed by their other devices, asks to be recognized`, bobFrom, longWait)
	alice2.WaitScreen(`State of alice-device \(device the backup comes from\):`, longWait)
	alice2.Answer("no longer in use or broken")
	alice2.WaitScreen(`other devices with this identity that do not appear here`, shortWait)
	from := alice2.LineCount("Console")
	alice2.Answer("No")
	fp := alice2.Wait("Console", `The identity's key stays.*fingerprint of this device: (.+)\. The old devices expire`, from, shortWait)
	fingerprint := regexp.MustCompile(`fingerprint of this device: (.+)\. The old`).FindStringSubmatch(fp.Text)[1]

	bob.WaitContact("alice", func(c Contact) bool { return c.InDanger }, "alice in danger", shortWait)
	bob.Send("/sec-verify alice")
	bob.WaitScreen(`alice( \(alice\))? has devices still to confirm`, shortWait)
	if !strings.Contains(bob.Screen(), fingerprint) {
		t.Fatalf("bob does not show the fingerprint %q:\n%s", fingerprint, bob.Screen())
	}
	bobFrom = bob.LineCount("Console")
	bob.Key("enter")
	bob.Wait("Console", `device of alice( \(alice\))? confirmed`, bobFrom, shortWait)
	bob.WaitContact("alice", func(c Contact) bool { return !c.InDanger }, "alice out of danger", shortWait)

	alice2.Send("/grp-invite bob")
	room := bob.WaitScreenMatch(`alice invites you to group (\w+)`, longWait)[1]
	bob.Answer("Accept")
	alice2.WaitUsers(room, []string{"alice", "bob"}, longWait)
	bob.WaitUsers(room, []string{"alice", "bob"}, longWait)
	alice2.Focus(room)
	alice2.Send("on the restored device")
	if got := bob.Wait(room, "^alice: on the restored device$", 0, shortWait); got.Sig != "ok" {
		t.Errorf("bob got alice's message with sig %q", got.Sig)
	}
}

// TestRestoreAllLostSeized: alice restores the identity with no device
// left and declares alice-device lost or seized; Neutrino goes on to the
// substitution of the identity's key with no device in use. bob picks
// the new key with /sec-verify and the room works.
func TestRestoreAllLostSeized(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	alice.Quit()

	bobFrom := bob.LineCount("Console")
	alice2 := r.StartRestored(alice, "alice2", map[string]any{"restore_all_lost": true})
	alice2.WaitScreen(`State of alice-device \(device the backup comes from\):`, longWait)
	alice2.Answer("lost or seized")
	alice2.WaitScreen(`other devices with this identity that do not appear here`, shortWait)
	from := alice2.LineCount("Console")
	alice2.Answer("No")
	alice2.Wait("Console", `A device of the identity is lost or seized: replace the identity's key`, from, shortWait)
	alice2.WaitScreen(`The 24 new words of your identity`, shortWait)
	words := map[string]string{}
	for _, m := range regexp.MustCompile(`(\d+)\. ([a-z]+)`).FindAllStringSubmatch(alice2.Screen(), -1) {
		words[m[1]] = m[2]
	}
	alice2.Key("enter")
	for k := 0; k < 3; k++ {
		n := alice2.WaitScreenMatch(`Word number (\d+):`, shortWait)[1]
		alice2.Type(words[n])
		alice2.Key("enter")
		time.Sleep(200 * time.Millisecond)
	}
	alice2.Wait("Console", `identity key replaced`, from, shortWait)
	alice2.WaitScreen(`The 24 words are NEW`, shortWait)
	alice2.Key("esc")

	bob.Wait("Console", `alice announced a new identity key not confirmed by enough of their devices`, bobFrom, longWait)
	bob.Send("/sec-verify alice")
	bob.WaitScreen(`Code of key 1: `, shortWait)
	bob.Key("enter")
	bob.Wait("Console", `alice replaced the key of their identity`, bobFrom, shortWait)

	alice2.Send("/grp-invite bob")
	room := bob.WaitScreenMatch(`alice invites you to group (\w+)`, longWait)[1]
	bob.Answer("Accept")
	alice2.WaitUsers(room, []string{"alice", "bob"}, longWait)
	bob.WaitUsers(room, []string{"alice", "bob"}, longWait)
	alice2.Focus(room)
	alice2.Send("under the new key")
	if got := bob.Wait(room, "^alice: under the new key$", 0, shortWait); got.Sig != "ok" {
		t.Errorf("bob got alice's message with sig %q", got.Sig)
	}
}

// TestRoomDangerWarning: a device of alice that no other device of hers
// introduced asks bob to be recognized, so alice is in danger for bob.
// In a room with alice, bob sees the notice under the members, and his
// first message waits for the answer to the warning: Esc keeps it
// unsent, Enter writes anyway.
func TestRoomDangerWarning(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	Pair(alice, bob)
	room := OpenRoom(bob, alice)

	bobFrom := bob.LineCount("Console")
	r.StartRestored(alice, "alice2", map[string]any{"restore_all_lost": true})
	bob.Wait("Console", `alice: a new device, not confirmed by their other devices, asks to be recognized`, bobFrom, longWait)
	bob.WaitContact("alice", func(c Contact) bool { return c.InDanger }, "alice in danger", shortWait)

	bob.Focus(room)
	bob.WaitScreen(`In danger: alice`, shortWait)
	bob.Send("first try")
	bob.WaitScreen(`alice is in danger: a device of alice may be in the hands of an attacker`, shortWait)
	bob.Key("esc")
	bob.WaitScreen(`message not sent`, shortWait)
	bob.Send("written anyway")
	bob.WaitScreen(`alice is in danger`, shortWait)
	bob.Key("enter")
	alice.Wait(room, "^bob: written anyway$", 0, shortWait)
	bob.Send("no question now")
	alice.Wait(room, "^bob: no question now$", 0, shortWait)
}

// TestSelfDestroyedSiblingNotice: alice2 destroys itself with /sec-nukex;
// alice, which hosts the same identity, shows when and why, with the
// advice on the passwords, once.
func TestSelfDestroyedSiblingNotice(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)

	alice2.SendEnding("/sec-nukex")
	waitIdentity(t, alice2, decoyName(alice), longWait)
	// The alert of the device network comes first, with the reason.
	alice.WaitScreen(`device alice2-device destroyed its own real identities \(immediate nuke\)`, longWait)
	alice.Key("esc")
	alice.WaitScreen(`The device alice2-device destroyed itself on [0-9 :-]+ \(immediate nuke\)`, longWait)
	alice.Answer("Ok")
	alice.Send("/dev-list")
	alice.WaitScreen(`Devices of this identity:`, shortWait)
	if strings.Contains(alice.Screen(), "destroyed itself") {
		t.Fatal("the notice came back after Ok")
	}
}

// TestDangerReportedToNonContact: in bob's group with alice and carol,
// carol is not alice's contact; once alice is in danger at bob, bob's
// device reports it to the room and carol sees the notice and alice in
// danger among the members.
func TestDangerReportedToNonContact(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	carol := r.Start("carol")
	Pair(alice, bob)
	Pair(carol, bob)
	room := OpenRoom(bob, alice, carol)

	bobFrom := bob.LineCount("Console")
	r.StartRestored(alice, "alice2", map[string]any{"restore_all_lost": true})
	bob.Wait("Console", `alice: a new device, not confirmed by their other devices, asks to be recognized`, bobFrom, longWait)
	bob.WaitContact("alice", func(c Contact) bool { return c.InDanger }, "alice in danger", shortWait)

	carol.WaitScreen(`Another member reports that alice lost control of one of their devices`, longWait)
	carol.Answer("Ok")
	carol.Focus(room)
	carol.WaitScreen(`In danger: alice`, shortWait)
}

// TestDangerReportedOnRevokedMember: a member's device in the room is
// revoked (it destroys itself); the host, its contact, reports it to
// the member that is not its contact, with a knock to that member's
// device.
func TestDangerReportedOnRevokedMember(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")
	carol := r.Start("carol")
	Pair(alice, bob)
	Pair(carol, bob)
	room := OpenRoom(bob, alice, carol)

	alice.SendEnding("/sec-nukex")
	waitIdentity(t, alice, decoyName(alice), longWait)
	bob.WaitContact("alice", func(c Contact) bool { return c.AllRevoked }, "all devices revoked", longWait)

	carol.WaitScreen(`Another member reports that alice lost control of one of their devices`, 2*longWait)
	carol.Answer("Ok")
	carol.Focus(room)
	carol.WaitScreen(`In danger: alice`, shortWait)
}

// TestRestoredWordsOnlyOtherNetwork: a device restored from the 24 words
// alone founds a network of its own at birth, with no question on other
// devices. In an indoor sync alice and alice2 confirm each other with
// their codes in the identity only: both report the other network, the
// next indoor sync exchanges nothing and says so again, and /dev-list on
// both shows the other device valid, in another network.
func TestRestoredWordsOnlyOtherNetwork(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartRestored(alice, "alice2", map[string]any{"restore_words_only": true})
	if strings.Contains(alice2.Screen(), `Do you have other devices with Neutrino`) {
		t.Fatal("alice2 asks about other devices")
	}

	fromA, fromB := alice.LineCount("Console"), alice2.LineCount("Console")
	alice.StartIndoorSync()
	alice2.StartIndoorSync()
	codeA := alice.WaitScreenMatch(`Confirmation code of this device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	codeB := alice2.WaitScreenMatch(`Confirmation code of this device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	alice.WaitScreen(`Confirmation code shown on the screen of alice2-device:`, longWait)
	alice2.WaitScreen(`Confirmation code shown on the screen of alice-device:`, longWait)
	alice.Type(codeB)
	alice.Key("enter")
	alice2.Type(codeA)
	alice2.Key("enter")
	alice.Wait("Console", `alice2-device confirmed with its code in this identity\. It belongs to another network of devices`, fromA, longWait)
	alice2.Wait("Console", `alice-device confirmed with its code in this identity\. It belongs to another network of devices`, fromB, longWait)

	fromA, fromB = alice.LineCount("Console"), alice2.LineCount("Console")
	alice.StartIndoorSync()
	alice2.StartIndoorSync()
	alice.Wait("Console", `alice2-device is valid in this identity but belongs to another network of devices`, fromA, longWait)
	alice2.Wait("Console", `alice-device is valid in this identity but belongs to another network of devices`, fromB, longWait)

	waitDevicesPopup(t, alice, `alice2-device  valid[^(]*\(in another`)
	waitDevicesPopup(t, alice2, `alice-device  valid[^(]*\(in another`)
}

// TestNetworkEntryByCard: bob's device, alone in its own network, shows
// its network card; alice reads it from a TXT file with /net-add-device,
// each user types on one device the code shown on the other, and bob's
// device enters alice's network: both report it. Asked for its card
// again, bob's device, now with a sibling, is asked to leave alice's
// network first; once out, its card opens and alice is told bob left.
func TestNetworkEntryByCard(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	bob := r.Start("bob")

	fromA, fromB := alice.LineCount("Console"), bob.LineCount("Console")
	bob.Send("/net-show-card")
	bob.WaitScreen(`Network card of bob-device`, shortWait)
	card := filepath.Join(r.dir, "network-card-bob.txt")
	if err := os.WriteFile(card, []byte(bob.NetCardURI()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alice.Send("/net-add-device " + card)
	alice.Send(alice.NetPassword())
	codeB := bob.WaitScreenMatch(`Confirmation code of this device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	codeA := alice.WaitScreenMatch(`Confirmation code of this device:[\s│]+([A-Z2-7]{8})`, longWait)[1]
	alice.WaitScreen(`Confirmation code shown on the screen of bob-device:`, shortWait)
	bob.WaitScreen(`Confirmation code shown on the screen of alice-device:`, shortWait)
	alice.Type(codeB)
	alice.Key("enter")
	bob.Type(codeA)
	bob.Key("enter")
	alice.Wait("Console", `bob-device entered the network of this device`, fromA, longWait)
	bob.Wait("Console", `This device entered the network of alice-device`, fromB, longWait)

	fromA, fromB = alice.LineCount("Console"), bob.LineCount("Console")
	bob.Send("/net-show-card")
	bob.WaitScreen(`must first leave this one\. Leave now\?`, shortWait)
	bob.Answer("Leave")
	bob.Send(bob.NetPassword())
	bob.Wait("Console", `This device left its network of devices`, fromB, shortWait)
	bob.WaitScreen(`Network card of bob-device`, shortWait)
	alice.Wait("Console", `bob-device left the network of devices`, fromA, longWait)
	bob.Key("esc")
}

// TestNetLeave: alice2 leaves alice's network with /net-leave. alice is
// told alice2 left and asked whether it was the user; answered "it was
// me" with the leave code shown on alice2, alice still holds it valid in
// the identity, in another network; alice2 forms a network of its own and can show its network
// card.
func TestNetLeave(t *testing.T) {
	r := NewRun(t)
	alice := r.Start("alice")
	alice2 := r.StartSibling(alice, "alice2")
	joinIndoor(t, alice2, alice)

	fromA, from2 := alice.LineCount("Console"), alice2.LineCount("Console")
	alice2.Send("/net-leave")
	alice2.Answer("Leave")
	alice2.Send(alice2.NetPassword())
	alice2.Wait("Console", `This device left its network of devices and now forms a network of its own`, from2, shortWait)
	alice.Wait("Console", `alice2-device left the network of devices: it stays in the identities`, fromA, longWait)
	alice2.Wait("Console", `All the former devices of the network received the exit of this device`, from2, longWait)
	code := alice2.Wait("Console", `Leave code of this device: ([A-Z2-7]{8})\.`, from2, shortWait)
	alice.WaitScreen(`alice2-device left the network of devices on .*Was it you\?`, longWait)
	alice.Answer("it was me, it is in my possession")
	alice.WaitScreen(`Leave code shown on the screen of alice2-device:`, shortWait)
	alice.Type(regexp.MustCompile(`([A-Z2-7]{8})\.`).FindStringSubmatch(code.Text)[1])
	alice.Key("enter")
	alice.Wait("Console", `alice2-device stays valid in the identities it hosts`, fromA, shortWait)
	waitDevicesPopup(t, alice, `alice2-device  valid[^(]*\(in another`)

	alice2.Send("/net-show-card")
	alice2.WaitScreen(`Network card of alice2-device`, shortWait)
	alice2.Key("esc")
}
