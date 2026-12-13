//go:build neutrino_agent && !race

package screens

import (
	"os"
	"testing"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// desktopSeesRevoked waits until desktop d sees every device of its
// contact name revoked, as the rescue pod or a sibling delivers it.
func desktopSeesRevoked(t *testing.T, d *desktopAgent, name string) {
	t.Helper()
	desktopWaitContact(t, d, name, "revoked", func(c deskContact) bool { return c.AllRevoked }, 2*e2eLong)
}

// androidRealIdentityGone checks that the real identity's passwords no
// longer open anything in the Android keystore file.
func androidRealIdentityGone(t *testing.T, h *uiHarness) {
	t.Helper()
	if _, ok, _ := keystore.LoadAndUnlock(h.st.KsPath, "file-pwd-1", "id-pwd-1"); ok {
		t.Fatal("android: the real identity still opens")
	}
}

// TestE2EAndroidDuressPinRevokedAtContact: the duress PIN typed at the
// interface lock switches the app to the decoy identity with no visible
// confirmation, the real identity no longer opens, and the desktop
// contact learns that the device is revoked.
func TestE2EAndroidDuressPinRevokedAtContact(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)

	setPIN(alice, "4321", "7", "2")
	lockNow(alice)
	pad(alice, "47321", true)
	androidWaitDecoy(t, alice, e2eLong)
	// The lock stays until the decoy's shell is in place, after the
	// republication (on Tor and I2P a few seconds).
	deadline := time.Now().Add(e2eLong)
	for {
		var locked bool
		alice.ui(func() { locked = alice.st.InterfaceLocked() })
		if !locked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("android: the decoy session is still locked")
		}
		time.Sleep(200 * time.Millisecond)
	}
	androidRealIdentityGone(t, alice)
	desktopSeesRevoked(t, bob, "alice")
}

// TestE2EAndroidTimedNukeRevokedAtContact: with the interface locked past
// the time nuke threshold, the periodic lock check runs the nuke: decoy
// identity, real identity gone, the contact sees the device revoked.
func TestE2EAndroidTimedNukeRevokedAtContact(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)

	alice.st.SetNukeTimeout(2 * time.Second)
	lockNow(alice)
	LockTick(alice.app, alice.st)
	var stillReal bool
	alice.ui(func() { stillReal = alice.st.KS != nil && !alice.st.KS.IsDuress })
	if !stillReal {
		t.Fatal("android: nuked before the threshold")
	}
	deadline := time.Now().Add(e2eLong)
	for {
		alice.ui(func() { LockTick(alice.app, alice.st) })
		var decoy bool
		alice.ui(func() { decoy = alice.st.KS != nil && alice.st.KS.IsDuress })
		if decoy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: time nuke never ran; console %q", alice.st.ConsoleLines())
		}
		time.Sleep(500 * time.Millisecond)
	}
	androidRealIdentityGone(t, alice)
	desktopSeesRevoked(t, bob, "alice")
}

// TestE2EAndroidDecoyPasswordAtUnlock: after /quit, the decoy password at
// the unlock page opens the decoy identity and wipes the real one: its
// passwords no longer open anything, the decoy has none of its contacts.
func TestE2EAndroidDecoyPasswordAtUnlock(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	deskPub := pairAndroidDesktop(t, alice, bob)

	alice.ui(func() { doQuit(alice.app, alice.st) })
	alice.waitText(i18n.T("android.unlock_title"))
	alice.set(i18n.T("android.password_file_prompt"), "file-pwd-1")
	alice.set(i18n.T("android.password_identity_prompt"), "decoy-pwd-1")
	alice.tap(i18n.T("android.unlock"))
	alice.waitText(i18n.T("tui.conn_title"))
	if alice.st.KS == nil || !alice.st.KS.IsDuress {
		t.Fatal("android: the decoy password did not open the decoy identity")
	}
	if _, ok := alice.st.KS.GetContactByPub(deskPub); ok {
		t.Fatal("android: the decoy identity shows the real identity's contact")
	}
	androidRealIdentityGone(t, alice)
}

// TestE2EAndroidNukexAlertsSibling: the Android device of an identity
// with a desktop sibling destroys itself; the sibling receives its
// self-alert and delivers the device's revocation, so the contact sees
// one device revoked and the sibling still valid.
func TestE2EAndroidNukexAlertsSibling(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)
	alice2 := r.startAndroidSibling(alice, "alice2")
	androidJoinDesktop(t, alice, alice2)
	desktopWaitContact(t, bob, "alice", "with two ready devices", func(c deskContact) bool { return c.ReadyDevices == 2 }, 2*e2eLong)

	alice.ui(func() { dispatchGlobalCommand(alice.app, alice.st, "/sec-nukex") })
	androidWaitDecoy(t, alice, e2eLong)
	alice2.waitScreen(`SECURITY ALERT FROM THE DEVICE NETWORK`, 2*e2eLong)
	desktopWaitContact(t, bob, "alice", "with phone revoked and alice2 valid", func(c deskContact) bool { return c.RevokedDevices == 1 && !c.AllRevoked }, 2*e2eLong)
}

// TestE2EAndroidClearAll: the secure erasure (Settings, NUKE typed back)
// overwrites and deletes every file of the app and returns to the first
// run; the keystore no longer exists.
func TestE2EAndroidClearAll(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)

	alice.show(BuildNuke)
	alice.set("NUKE", "nuke")
	alice.tap(i18n.T("android.nuke_confirm_button"))
	alice.waitText(i18n.T("android.nuke_wrong_confirmation"))
	if _, err := os.Stat(alice.st.KsPath); err != nil {
		t.Fatalf("android: keystore gone after a wrong confirmation: %v", err)
	}
	ksPath := alice.st.KsPath
	alice.set("NUKE", "NUKE")
	alice.tap(i18n.T("android.nuke_confirm_button"))
	deadline := time.Now().Add(e2eLong)
	for {
		_, err := os.Stat(ksPath)
		var cleared bool
		alice.ui(func() { cleared = alice.st.KS == nil })
		if os.IsNotExist(err) && cleared {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: keystore still there (%v) or session open (%v)", err, !cleared)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestE2EAndroidDeleteLastIdentity: a wrong identity password deletes
// nothing; the right one, with the further confirmation of the file's
// last identity, wipes the app's files and returns to the first run, and
// the desktop contact sees the device revoked.
func TestE2EAndroidDeleteLastIdentity(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	alice := r.startAndroid()
	bob := r.startDesktop("bob")
	pairAndroidDesktop(t, alice, bob)

	alice.show(BuildDeleteIdentity)
	ph := i18n.T("android.lock_password_placeholder")
	alice.set(ph, "wrong")
	alice.tap(i18n.T("android.del_identity_button"))
	alice.waitText(i18n.T("tui.del_identity_wrong_password"))
	ksPath := alice.st.KsPath
	if _, err := os.Stat(ksPath); err != nil {
		t.Fatalf("android: keystore gone after a wrong password: %v", err)
	}
	alice.set(ph, "id-pwd-1")
	alice.tap(i18n.T("android.del_identity_button"))
	alice.waitButton(i18n.T("android.yes"))
	t.Logf("android screen at the confirmation:\n%s", alice.screenDump())
	alice.tap(i18n.T("android.yes"))
	deadline := time.Now().Add(2 * e2eLong)
	for {
		_, err := os.Stat(ksPath)
		var cleared bool
		alice.ui(func() { cleared = alice.st.KS == nil })
		if os.IsNotExist(err) && cleared {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: keystore still there (%v) or session open (%v)", err, !cleared)
		}
		time.Sleep(200 * time.Millisecond)
	}
	desktopSeesRevoked(t, bob, "alice")
}
