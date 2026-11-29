//go:build neutrino_agent && !race

package screens

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"neutrino/androidapp/chat"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// androidNetPassword is the device network password of the Android
// session (newSessionHarness).
const androidNetPassword = "net-pwd-1"

// androidExportBackup writes the Android identity's 24 words and backup
// file to dir, in the layout the desktop agent restores from
// (restore_from), with an invitation sealed under the Android network
// password: the counterpart of "neutrino backup" on the desktop.
func androidExportBackup(t *testing.T, h *uiHarness, dir string) {
	t.Helper()
	words, err := h.st.KS.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invite, err := h.st.Session.NewInvite(androidNetPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.Session.AnnounceInvite(h.st.KsPath, invite); err != nil {
		t.Fatal(err)
	}
	data, err := h.st.Session.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "words.txt"), []byte(strings.Join(words, " ")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backup.bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// startAndroidSibling starts a desktop device named name, restored from
// a backup of the Android identity: the birth of a sibling.
func (r *e2eRun) startAndroidSibling(h *uiHarness, name string) *desktopAgent {
	r.t.Helper()
	dir := filepath.Join(r.dir, "backup-for-"+name)
	androidExportBackup(r.t, h, dir)
	return r.startDesktopWith(name, map[string]any{
		"username":                    h.st.KS.Username,
		"restore_from":                dir,
		"restore_origin_net_password": androidNetPassword,
	})
}

// netPassword is the desktop agent's device network password.
func (d *desktopAgent) netPassword() string { return "pi-" + d.name + "-net" }

// androidDesktopIndoorSync runs the indoor sync between the Android
// session (the Security page's button) and desktop d at once, and waits
// until both report it completed.
func androidDesktopIndoorSync(t *testing.T, h *uiHarness, d *desktopAgent) {
	t.Helper()
	from := d.lineCount("Console")
	h.show(BuildDevices)
	h.set(i18n.T("android.net_password_prompt"), androidNetPassword)
	h.tap(i18n.T("android.indoor_sync_button"))
	d.send("/sec-indoor-sync")
	d.send(d.netPassword())
	d.wait("Console", `indoor sync completed: contacts and known devices updated`, from, e2eLong)
	deadline := time.Now().Add(e2eLong)
	for !h.hasText(i18n.T("tui.indoor_sync_done")) {
		if time.Now().After(deadline) {
			t.Fatalf("android: indoor sync never completed; labels %q", h.texts())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// androidSiblingValid waits until the Android sibling list holds the
// device labelled label, valid in the network.
func androidSiblingValid(t *testing.T, h *uiHarness, label string) {
	t.Helper()
	deadline := time.Now().Add(e2eLong)
	for {
		d, ok := h.st.Session.Devices()
		states := h.st.Session.SiblingStates()
		if ok {
			for _, s := range d.Siblings {
				if s.Label == label && states[string(s.DeviceID)] == keystore.SiblingValid {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: %s never valid among the siblings; console %q", label, h.st.ConsoleLines())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// desktopSiblingValid waits until desktop d lists the sibling labelled
// label without "to confirm". A pop-up the network opens in the meantime
// (a new device, an alert) is closed and the list asked again.
func desktopSiblingValid(t *testing.T, d *desktopAgent, label string) {
	t.Helper()
	re := regexp.MustCompile(regexp.QuoteMeta(label) + ` ·[0-9a-f]+  [^\n]*`)
	deadline := time.Now().Add(e2eLong)
	for {
		d.send("/sec-devices")
		screen := ""
		for wait := time.Now().Add(3 * time.Second); time.Now().Before(wait); time.Sleep(100 * time.Millisecond) {
			if screen = d.screenOrErr(); strings.Contains(screen, "sibling devices of this file:") {
				break
			}
		}
		listed := strings.Contains(screen, "sibling devices of this file:")
		line := re.FindString(screen)
		d.key("esc")
		if listed && line != "" && !strings.Contains(line, "to confirm") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %s never valid among the siblings\n%s", d.name, label, screen)
		}
		time.Sleep(time.Second)
	}
}

// desktopHasContact waits until desktop d has contact name with a
// valid device.
func desktopHasContact(t *testing.T, d *desktopAgent, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, c := range d.contacts() {
			if c.Username == name {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: contact %s never arrived; contacts %+v", d.name, name, d.contacts())
		}
		time.Sleep(time.Second)
	}
}

// TestE2EAndroidDesktopSiblingUpdate: a desktop device restored from a
// backup of the Android identity becomes its sibling: both run the
// indoor sync over the LAN, each lists the other as a valid sibling, and
// a contact added on Android reaches the desktop through an identity
// update over the network, with no command.
func TestE2EAndroidDesktopSiblingUpdate(t *testing.T) {
	r := newE2ERun(t)
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	alice2 := r.startAndroidSibling(alice, "alice2")

	androidDesktopIndoorSync(t, alice, alice2)
	androidSiblingValid(t, alice, "alice2-device")
	desktopSiblingValid(t, alice2, "phone")

	from := alice2.lineCount("Console")
	pairAndroidDesktop(t, alice, bob)
	desktopHasContact(t, alice2, "bob", 2*e2eLong)
	alice2.wait("Console", `identity data updated from device phone`, from, e2eShort)
}

// desktopIndoorSync runs the indoor sync between desktops a and b.
func desktopIndoorSync(t *testing.T, a, b *desktopAgent) {
	t.Helper()
	fromA, fromB := a.lineCount("Console"), b.lineCount("Console")
	for _, d := range []*desktopAgent{a, b} {
		d.send("/sec-indoor-sync")
		d.send(d.netPassword())
	}
	a.wait("Console", `indoor sync completed: contacts and known devices updated`, fromA, e2eLong)
	b.wait("Console", `indoor sync completed: contacts and known devices updated`, fromB, e2eLong)
}

// desktopCosign confirms on cosigner, with /sec-device-cosign, the
// request matching what asked by requester, with the code requester
// shows; popup, when not empty, is the pop-up the request opens on
// cosigner first; done is the Console line cosigner reports.
func desktopCosign(t *testing.T, cosigner, requester *desktopAgent, what, popup, done string) {
	t.Helper()
	if popup != "" {
		cosigner.waitScreen(popup, e2eLong)
		cosigner.key("esc")
	}
	deadline := time.Now().Add(e2eLong)
	for {
		from := cosigner.lineCount("Console")
		cosigner.send("/sec-device-cosign")
		if strings.Contains(cosigner.screenOrErr(), "which request do you want to confirm?") {
			break
		}
		cosigner.wait("Console", `no request of your other devices to confirm`, from, e2eShort)
		if time.Now().After(deadline) {
			t.Fatalf("the request never reached %s", cosigner.name)
		}
		time.Sleep(time.Second)
	}
	cosigner.waitScreen(what, e2eShort)
	cosigner.key("enter")
	code := requester.waitScreen(`Confirmation code requested by `+cosigner.name+`-device:[\s│]+([A-Z2-7]{8})`, e2eLong)[1]
	requester.key("enter")
	cosigner.waitScreen(`If you asked it from `+requester.name+`-device, type the code shown on`, e2eShort)
	from := cosigner.lineCount("Console")
	cosigner.typeText(code)
	cosigner.key("enter")
	cosigner.send(cosigner.netPassword())
	cosigner.wait("Console", done, from, e2eShort)
}

// androidWaitDecoy waits until the Android session runs on the decoy
// identity.
func androidWaitDecoy(t *testing.T, h *uiHarness, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var decoy bool
		h.ui(func() { decoy = h.st.KS != nil && h.st.KS.IsDuress })
		if decoy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("android never switched to the decoy identity; console %q", h.st.ConsoleLines())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// desktopWaitContact waits until desktop d's contact name satisfies ok.
func desktopWaitContact(t *testing.T, d *desktopAgent, name, what string, ok func(deskContact) bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, c := range d.contacts() {
			if c.Username == name && ok(c) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: contact %s never %s; contacts %+v", d.name, name, what, d.contacts())
		}
		time.Sleep(time.Second)
	}
}

// TestE2EAndroidRemotelyWiped: the Android device and two desktop
// devices of the same identity form the sibling network; one desktop
// asks the remote wipe of the Android device, the other confirms it
// with the code shown by the first, and the Android app goes on as the
// decoy identity.
func TestE2EAndroidRemotelyWiped(t *testing.T) {
	r := newE2ERun(t)
	alice := r.startAndroid()
	alice2 := r.startAndroidSibling(alice, "alice2")
	androidDesktopIndoorSync(t, alice, alice2)
	alice3 := r.startAndroidSibling(alice, "alice3")
	androidDesktopIndoorSync(t, alice, alice3)
	desktopIndoorSync(t, alice2, alice3)
	androidSiblingValid(t, alice, "alice2-device")
	androidSiblingValid(t, alice, "alice3-device")
	for _, d := range []*desktopAgent{alice2, alice3} {
		desktopSiblingValid(t, d, "phone")
	}
	desktopSiblingValid(t, alice2, "alice3-device")
	desktopSiblingValid(t, alice3, "alice2-device")

	alice2.send("/sec-remote-nuke")
	alice2.waitScreen(`which device do you want to remotely wipe\?`, e2eShort)
	for i := 0; i < 4 && !strings.Contains(alice2.screenOrErr(), `Remotely wipe "phone"?`); i++ {
		alice2.key("enter")
		time.Sleep(300 * time.Millisecond)
		if strings.Contains(alice2.screenOrErr(), `Remotely wipe "`) && !strings.Contains(alice2.screenOrErr(), `Remotely wipe "phone"?`) {
			alice2.key("esc")
			alice2.send("/sec-remote-nuke")
			alice2.waitScreen(`which device do you want to remotely wipe\?`, e2eShort)
			for k := 0; k <= i; k++ {
				alice2.key("down")
			}
		}
	}
	alice2.waitScreen(`Remotely wipe "phone"\? Irreversible action\. \[y/n\]`, e2eShort)
	from := alice2.lineCount("Console")
	alice2.typeText("y")
	alice2.send(alice2.netPassword())
	alice2.wait("Console", `remote wipe of phone asked`, from, e2eShort)

	desktopCosign(t, alice3, alice2, `alice2-device asks the remote wipe of phone`, `SECURITY ALERT FROM THE DEVICE NETWORK`, `confirmed by (enough of your devices, it is carried out|\d of your devices out of \d)`)
	androidWaitDecoy(t, alice, 2*e2eLong)
}

// TestE2EAndroidNukexRevokedAtContact: /sec-nukex in the Android
// Console switches the app to the decoy identity, and the rescue pod
// tells the desktop contact that the device is revoked.
func TestE2EAndroidNukexRevokedAtContact(t *testing.T) {
	r := newE2ERun(t)
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)

	alice.ui(func() { dispatchGlobalCommand(alice.app, alice.st, "/sec-nukex") })
	androidWaitDecoy(t, alice, e2eLong)
	desktopWaitContact(t, bob, "alice", "revoked", func(c deskContact) bool { return c.AllRevoked }, 2*e2eLong)
}

// TestE2EAndroidRotateRootKey: the Android identity replaces its root
// through the Security page (24 new words, three asked back); the
// desktop contact, with no other device of alice to confirm it, chooses
// the new key after the out-of-band verification, keeps reaching alice
// at the same address, and a room between them works under the new key.
func TestE2EAndroidRotateRootKey(t *testing.T) {
	r := newE2ERun(t)
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)
	oldAddr := alice.st.MyAddr

	bobFrom := bob.lineCount("Console")
	alice.show(BuildAppSettings)
	alice.tap(i18n.T("android.rotate_key_button"))
	alice.tap(i18n.T("android.yes"))
	alice.waitText(i18n.T("tui.root_sub_words_title"))
	words := map[string]string{}
	for _, l := range alice.texts() {
		for _, m := range regexp.MustCompile(`(\d+)\. ([a-z]+)`).FindAllStringSubmatch(l, -1) {
			words[m[1]] = m[2]
		}
	}
	if len(words) != 24 {
		t.Fatalf("android: %d words shown; labels %q", len(words), alice.texts())
	}
	alice.tap(i18n.T("android.ok"))
	for k := 0; k < 3; k++ {
		var n string
		deadline := time.Now().Add(e2eShort)
		for n == "" {
			for _, l := range alice.texts() {
				if m := regexp.MustCompile(`(\d+)`).FindStringSubmatch(l); m != nil && strings.Contains(l, strings.Split(i18n.T("tui.root_sub_check_prompt"), "%")[0]) {
					n = m[1]
				}
			}
			if n == "" && time.Now().After(deadline) {
				t.Fatalf("android: word prompt never shown; labels %q", alice.texts())
			}
			time.Sleep(50 * time.Millisecond)
		}
		alice.setEntry(alice.entry(""), words[n])
		alice.tap(i18n.T("android.ok"))
		settle()
	}
	waitConsole(alice, i18n.T("tui.root_sub_started"))

	bob.wait("Console", `alice announced a new identity key not confirmed by enough of their devices`, bobFrom, 2*e2eLong)
	bob.send("/sec-verify alice")
	bob.waitScreen(`Code of key 1: `, e2eShort)
	bob.key("enter")
	bob.wait("Console", `alice replaced the key of their identity`, bobFrom, e2eShort)
	if alice.st.MyAddr != oldAddr {
		t.Errorf("android address changed: %s, was %s", alice.st.MyAddr, oldAddr)
	}

	room := desktopHostsRoom(t, alice, bob)
	from := bob.lineCount(room.GroupID)
	alice.set(i18n.T("android.room_tab_input_placeholder"), "after the new key")
	alice.tap(i18n.T("android.room_tab_send"))
	bob.waitSigned(room.GroupID, `^alice: after the new key$`, from)
}

// TestE2EAndroidDangerNoticeFromHost: the desktop host bob has the
// Android identity alice and the desktop dave as contacts, alice and
// dave are not contacts of each other; dave's device destroys itself,
// bob sees it revoked and tells alice with a knock to her device: the
// Android app shows the report and the room marks dave in danger.
func TestE2EAndroidDangerNoticeFromHost(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	dave := r.startDesktop("dave")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	pairDesktops(bob, dave)

	bob.send("/grp-invite alice dave")
	alice.waitButton(i18n.T("android.accept"))
	alice.tap(i18n.T("android.accept"))
	sub := dave.waitScreen(`bob invites you to group (\w+)`, e2eLong)
	dave.key("enter")
	groupID := sub[1]
	bob.waitUsers(groupID, []string{"alice", "bob", "dave"}, e2eLong)
	// dave connected on its side too: until then its "connecting" popup
	// takes the next key.
	dave.waitUsers(groupID, []string{"alice", "bob", "dave"}, e2eLong)
	var rs *chat.RoomState
	deadline := time.Now().Add(e2eLong)
	for rs == nil || len(rs.MembersSnapshot()) < 3 {
		rs = alice.st.RoomByGroupID(groupID)
		if time.Now().After(deadline) {
			t.Fatalf("android: room %s never complete", groupID)
		}
		time.Sleep(200 * time.Millisecond)
	}

	dave.send("/sec-nukex")
	desktopWaitContact(t, bob, "dave", "revoked", func(c deskContact) bool { return c.AllRevoked }, 2*e2eLong)
	notice := fmt.Sprintf(i18n.T("tui.member_danger_notice"), "dave", "dave", "dave")
	deadline = time.Now().Add(2 * e2eLong)
	for !alice.hasText(notice) {
		if time.Now().After(deadline) {
			t.Fatalf("android: no danger report; labels %q", alice.texts())
		}
		time.Sleep(200 * time.Millisecond)
	}
	alice.tap(i18n.T("tui.self_destroyed_ok"))
	var daveKey shared.HexKey
	for _, mem := range rs.MembersSnapshot() {
		if mem.Username == "dave" {
			daveKey = chat.MemberKey(mem)
		}
	}
	if !rs.DangerReported(daveKey) {
		t.Error("android: dave not marked in danger in the room")
	}
}

// desktopWaitIdentity waits until desktop d's TUI runs as username,
// across the re-entry after a nuke, when the agent socket is recreated.
func desktopWaitIdentity(t *testing.T, d *desktopAgent, username string, timeout time.Duration) {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(username) + `:\s`)
	deadline := time.Now().Add(timeout)
	for {
		var r struct {
			Screen string `json:"screen"`
		}
		if err := d.try(map[string]any{"cmd": "screen"}, &r); err == nil {
			if re.MatchString(r.Screen) {
				return
			}
		} else if conn, derr := net.Dial("unix", filepath.Join(d.dir, "sock")); derr == nil {
			d.conn.Close()
			d.conn, d.rd = conn, bufio.NewReaderSize(conn, 1<<20)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never ran as %s\n%s", d.name, username, d.screenOrErr())
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// threeAndroidSiblings starts the Android device and two desktop
// siblings, alice2 and alice3, every pair met in an indoor sync and each
// valid on the others.
func threeAndroidSiblings(t *testing.T, r *e2eRun) (alice *uiHarness, alice2, alice3 *desktopAgent) {
	t.Helper()
	alice = r.startAndroid()
	alice2 = r.startAndroidSibling(alice, "alice2")
	androidDesktopIndoorSync(t, alice, alice2)
	alice3 = r.startAndroidSibling(alice, "alice3")
	androidDesktopIndoorSync(t, alice, alice3)
	desktopIndoorSync(t, alice2, alice3)
	androidSiblingValid(t, alice, "alice2-device")
	androidSiblingValid(t, alice, "alice3-device")
	for _, d := range []*desktopAgent{alice2, alice3} {
		desktopSiblingValid(t, d, "phone")
	}
	desktopSiblingValid(t, alice2, "alice3-device")
	desktopSiblingValid(t, alice3, "alice2-device")
	return alice, alice2, alice3
}

// androidShownCode waits for the confirmation code requested by
// requester on the Android screen and returns it.
func androidShownCode(t *testing.T, h *uiHarness, requester string) string {
	t.Helper()
	prefix := strings.SplitN(fmt.Sprintf(i18n.T("tui.confirm_code_shown"), requester, ""), "\n", 2)[0]
	re := regexp.MustCompile(`([A-Z2-7]{8})`)
	deadline := time.Now().Add(e2eLong)
	for {
		for _, l := range h.texts() {
			if strings.Contains(l, prefix) {
				if m := re.FindStringSubmatch(l[len(prefix):]); m != nil {
					return m[1]
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: no code requested by %s; labels %q", requester, h.texts())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestE2EAndroidRemoteWipesDesktop: the Android device asks the remote
// wipe of the desktop sibling alice3; alice2 confirms it with the code
// shown on the Android screen, and alice3 goes on as the decoy identity.
func TestE2EAndroidRemoteWipesDesktop(t *testing.T) {
	r := newE2ERun(t)
	alice, alice2, alice3 := threeAndroidSiblings(t, r)

	alice.show(BuildDevices)
	alice.tap(i18n.T("android.remote_nuke_button"))
	alice.tap("alice3-device")
	alice.waitText(fmt.Sprintf(i18n.T("android.remote_nuke_confirm"), "alice3-device"))
	alice.tap(i18n.T("android.yes"))
	answerNetPassword(alice, androidNetPassword)
	waitConsole(alice, fmt.Sprintf(i18n.T("tui.remote_nuke_issued"), "alice3-device"))

	alice2.waitScreen(`SECURITY ALERT FROM THE DEVICE NETWORK`, e2eLong)
	alice2.key("esc")
	deadline := time.Now().Add(e2eLong)
	for {
		from := alice2.lineCount("Console")
		alice2.send("/sec-device-cosign")
		if strings.Contains(alice2.screenOrErr(), "which request do you want to confirm?") {
			break
		}
		alice2.wait("Console", `no request of your other devices to confirm`, from, e2eShort)
		if time.Now().After(deadline) {
			t.Fatal("the request never reached alice2")
		}
		time.Sleep(time.Second)
	}
	alice2.waitScreen(`phone asks the remote wipe of alice3-device`, e2eShort)
	alice2.key("enter")
	code := androidShownCode(t, alice, "alice2-device")
	alice.tap("<")
	alice2.waitScreen(`If you asked it from phone, type the code shown on`, e2eShort)
	from := alice2.lineCount("Console")
	alice2.typeText(code)
	alice2.key("enter")
	alice2.send(alice2.netPassword())
	alice2.wait("Console", `confirmed by (enough of your devices, it is carried out|\d of your devices out of \d)`, from, e2eShort)
	desktopWaitIdentity(t, alice3, "alice-duress", 2*e2eLong)
}

// TestE2EAndroidCosignsRemoteWipe: the desktop alice2 asks the remote
// wipe of the desktop alice3; the Android device confirms it from its
// Security page with the code shown by alice2, and alice3 goes on as the
// decoy identity.
func TestE2EAndroidCosignsRemoteWipe(t *testing.T) {
	r := newE2ERun(t)
	alice, alice2, alice3 := threeAndroidSiblings(t, r)

	alice2.send("/sec-remote-nuke")
	alice2.waitScreen(`which device do you want to remotely wipe\?`, e2eShort)
	for i := 0; i < 3 && !strings.Contains(alice2.screenOrErr(), `Remotely wipe "alice3-device"?`); i++ {
		if strings.Contains(alice2.screenOrErr(), `Remotely wipe "`) {
			alice2.key("esc")
			alice2.send("/sec-remote-nuke")
			alice2.waitScreen(`which device do you want to remotely wipe\?`, e2eShort)
			for k := 0; k <= i; k++ {
				alice2.key("down")
			}
		}
		alice2.key("enter")
		time.Sleep(300 * time.Millisecond)
	}
	alice2.waitScreen(`Remotely wipe "alice3-device"\? Irreversible action\. \[y/n\]`, e2eShort)
	from := alice2.lineCount("Console")
	alice2.typeText("y")
	alice2.send(alice2.netPassword())
	alice2.wait("Console", `remote wipe of alice3-device asked`, from, e2eShort)

	text := ""
	deadline := time.Now().Add(e2eLong)
	for text == "" {
		if dc := alice.st.Device; dc != nil {
			for _, c := range dc.PendingCosigns(func() {}) {
				if c.RequesterName == "alice2-device" {
					text = c.Text
				}
			}
		}
		if text == "" && time.Now().After(deadline) {
			t.Fatalf("android: the request never arrived; console %q", alice.st.ConsoleLines())
		}
		time.Sleep(300 * time.Millisecond)
	}
	settle()
	for alice.dialogOpen() {
		alice.tap("<")
		settle()
	}
	alice.show(BuildDevices)
	alice.tap(i18n.T("android.cosign_title"))
	alice.tap(text)
	code := alice2.waitScreen(`Confirmation code requested by phone:[\s│]+([A-Z2-7]{8})`, e2eLong)[1]
	alice2.key("enter")
	// The code dialog opens once alice2's answer to the request is back
	// (on Tor and I2P a while after alice2 shows the code).
	prompt := fmt.Sprintf(i18n.T("tui.cosign_code_prompt"), text, "alice2-device", "alice2-device", "alice2-device")
	deadline = time.Now().Add(e2eLong)
	for !alice.hasText(prompt) {
		if time.Now().After(deadline) {
			t.Fatalf("android: the code dialog never opened; labels %q", alice.texts())
		}
		time.Sleep(200 * time.Millisecond)
	}
	settle()
	alice.setEntry(alice.entry(""), code)
	alice.set(i18n.T("android.net_password_prompt"), androidNetPassword)
	alice.tap(i18n.T("android.ok"))
	desktopWaitIdentity(t, alice3, "alice-duress", 2*e2eLong)
}

// desktopExportBackup writes desktop d's 24 words and backup file to
// dir, as "neutrino backup" does, with an invitation sealed under d's
// network password.
func (r *e2eRun) desktopExportBackup(d *desktopAgent, dir string) {
	r.t.Helper()
	export := exec.Command(buildDesktopAgent(r.t), "agent", "--net", "loopback", "--creds", "creds.json", "--export-backup", dir)
	export.Dir = d.dir
	export.Env = append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Join(d.dir, "cfg"), "HOME="+d.dir)
	if out, err := export.CombinedOutput(); err != nil {
		r.t.Fatalf("exporting %s's backup: %v\n%s", d.name, err, out)
	}
}

// startAndroidRestored restores on Android, through the restore and
// wizard pages, the identity of desktop d from its 24 words and backup
// file, answering that d is still in use with d's network password, and
// connects: the birth of an Android sibling of d.
func (r *e2eRun) startAndroidRestored(d *desktopAgent) *uiHarness {
	r.t.Helper()
	dir := filepath.Join(r.dir, "backup-of-"+d.name)
	r.desktopExportBackup(d, dir)
	words, err := os.ReadFile(filepath.Join(dir, "words.txt"))
	if err != nil {
		r.t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "backup.bin"))
	if err != nil {
		r.t.Fatal(err)
	}
	ks, err := keystore.ImportFromBackupFile(strings.Fields(string(words)), data)
	if err != nil {
		r.t.Fatal(err)
	}
	h := newUIHarness(r.t)
	h.ui(func() { h.st.Nav.Push(func() fyneObj { return buildRestoreDevices(h.app, h.st, ks) }) })
	h.tap(i18n.T("android.restore_still_have_yes"))
	h.set(i18n.T("android.net_password_prompt"), d.netPassword())
	h.tap(i18n.T("android.restore_origin_join"))
	fillPair(h, "file-pwd-1", "id-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.set(i18n.T("android.duress_username_prompt"), "decoy")
	fillPasswords(h, i18n.T("android.duress_new_prompt"), "decoy-pwd-1", "decoy-pwd-1")
	h.tap(i18n.T("android.continue"))
	h.set(i18n.T("android.device_label_prompt"), "phone")
	fillPasswords(h, i18n.T("android.net_password_prompt"), androidNetPassword, androidNetPassword)
	h.tap(i18n.T("android.continue"))
	h.tap(i18n.T("android.continue"))
	h.waitText(i18n.T("android.preconnect_title"))
	h.ui(func() { h.st.Nav.Pop() })
	return r.connectAndroid(h)
}

// TestE2EAndroidBornFromDesktopBackup: an Android device restored from a
// desktop's backup, with the desktop still in use, enters its sibling
// network with no indoor sync, carries the address book, and the
// desktop's contact sees both devices of the identity valid and talks
// with the Android one in a room.
func TestE2EAndroidBornFromDesktopBackup(t *testing.T) {
	r := newE2ERun(t)
	alice := r.startDesktop("alice")
	bob := r.startDesktop("bob")
	pairDesktops(alice, bob)

	phone := r.startAndroidRestored(alice)
	desktopSiblingValid(t, alice, "phone")
	androidSiblingValid(t, phone, "alice-device")
	var bobPub []byte
	for _, c := range phone.st.KS.ContactsSnapshot() {
		if c.Username == "bob" {
			bobPub = c.IdentityPub
		}
	}
	if bobPub == nil {
		t.Fatal("android: the backup's contact bob is missing")
	}
	desktopWaitContact(t, bob, "alice", "with two ready devices", func(c deskContact) bool { return c.ReadyDevices == 2 }, 2*e2eLong)
	androidWaitReady(phone, bobPub)

	room := desktopHostsRoom(t, phone, bob)
	from := bob.lineCount(room.GroupID)
	phone.set(i18n.T("android.room_tab_input_placeholder"), "from the restored phone")
	phone.tap(i18n.T("android.room_tab_send"))
	bob.waitSigned(room.GroupID, `^alice: from the restored phone$`, from)
}

// TestE2EAndroidRemovesSeizedDevice: with three devices of the identity,
// the Android device declares alice3 lost or seized (no remote nuke,
// the seizure time proposed), alice2 confirms the removal with the code
// shown on the Android screen, and the contact bob sees alice3 revoked
// while the other two devices stay valid.
func TestE2EAndroidRemovesSeizedDevice(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice, alice2, _ := threeAndroidSiblings(t, r)
	pairAndroidDesktop(t, alice, bob)
	desktopWaitContact(t, bob, "alice", "with three ready devices", func(c deskContact) bool { return c.ReadyDevices == 3 }, 3*e2eLong)

	alice.show(BuildDevices)
	alice.tap(i18n.T("android.remove_title"))
	alice.tap("alice3-device")
	alice.tap(i18n.T("tui.remove_kind_seized"))
	alice.tap(i18n.T("tui.remove_nuke_skip"))
	alice.waitText(fmt.Sprintf(i18n.T("tui.remove_since_prompt"), "alice3-device"))
	alice.tap(i18n.T("android.ok"))
	for alice.dialogOpen() {
		alice.tap("<")
		settle()
	}

	deadline := time.Now().Add(e2eLong)
	for {
		from := alice2.lineCount("Console")
		alice2.send("/sec-device-cosign")
		if strings.Contains(alice2.screenOrErr(), "which request do you want to confirm?") {
			break
		}
		alice2.key("esc")
		alice2.wait("Console", `no request of your other devices to confirm`, from, e2eShort)
		if time.Now().After(deadline) {
			t.Fatal("the removal request never reached alice2")
		}
		time.Sleep(time.Second)
	}
	alice2.waitScreen(`phone asks to remove alice3-device`, e2eShort)
	alice2.key("enter")
	code := androidShownCode(t, alice, "alice2-device")
	alice.tap("<")
	alice2.waitScreen(`If you asked it from phone, type the code shown on`, e2eShort)
	alice2.typeText(code)
	alice2.key("enter")
	time.Sleep(time.Second)
	if strings.Contains(alice2.screenOrErr(), "network password") {
		alice2.send(alice2.netPassword())
	}
	desktopWaitContact(t, bob, "alice", "with alice3 revoked and two devices valid", func(c deskContact) bool {
		return c.RevokedDevices == 1 && c.ReadyDevices == 2
	}, 3*e2eLong)
}

// TestE2EAndroidQueuesOnBackpressure: the desktop host is frozen while
// the Android member sends more messages than the backpressure slots;
// the last ones wait in the room's outbox (with a Console line) instead
// of being refused, and once the host resumes it shows all of them, in
// order, each once.
func TestE2EAndroidQueuesOnBackpressure(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	room := desktopHostsRoom(t, alice, bob)

	if err := bob.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stopped := true
	defer func() {
		if stopped {
			_ = bob.cmd.Process.Signal(syscall.SIGCONT)
		}
	}()
	const n = 8
	for i := 1; i <= n; i++ {
		alice.set(i18n.T("android.room_tab_input_placeholder"), fmt.Sprintf("held %d", i))
		alice.tap(i18n.T("android.room_tab_send"))
		settle()
		time.Sleep(100 * time.Millisecond)
	}
	waitConsole(alice, fmt.Sprintf(i18n.T("tui.send_queued_backpressure"), room.GroupID))
	time.Sleep(3 * time.Second)
	if err := bob.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	stopped = false

	bob.wait(room.GroupID, fmt.Sprintf(`^alice: held %d$`, n), 0, e2eLong)
	var got []string
	var r2 struct {
		Lines []deskLine `json:"lines"`
	}
	bob.do(map[string]any{"cmd": "lines", "tab": room.GroupID}, &r2)
	for _, l := range r2.Lines {
		if l.Username == "alice" {
			got = append(got, l.Text)
		}
	}
	var want []string
	for i := 1; i <= n; i++ {
		want = append(want, fmt.Sprintf("held %d", i))
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("bob shows %q, want %q", got, want)
	}
}
