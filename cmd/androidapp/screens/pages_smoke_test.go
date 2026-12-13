//go:build !race

package screens

import (
	"context"
	"testing"

	"fyne.io/fyne/v2"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/keystore"
)

// newSessionHarness returns a harness with an unlocked session, the state
// every page after the login expects, opened synchronously (no wizard
// goroutine racing the test).
func newSessionHarness(t *testing.T) *uiHarness {
	t.Helper()
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	return newSessionHarnessWith(t, ks)
}

// newSessionHarnessWith is newSessionHarness on a given identity, e.g. one
// restored from another device's 24 words.
func newSessionHarnessWith(t *testing.T, ks *keystore.Keystore) *uiHarness {
	t.Helper()
	h := newUIHarness(t)
	ks.SetDeviceLabel("phone")
	decoy, err := keystore.New("decoy")
	if err != nil {
		t.Fatal(err)
	}
	settings, err := config.Marshal(security.AndroidDefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	session, err := keystore.CreateFile(h.st.KsPath, "file-pwd-1", "id-pwd-1", "decoy-pwd-1", "net-pwd-1", ks, decoy, settings)
	if err != nil {
		t.Fatal(err)
	}
	openSession(h.app, h.st, session)
	return h
}

// TestEveryPageBuildsAndRenders builds every page reachable after the
// login (the ones that start the network excluded) and lays it out in the
// window: a page that panics or leaves a nil object fails here.
func TestEveryPageBuildsAndRenders(t *testing.T) {
	h := newSessionHarness(t)
	room := newTestRoomState(t, "alice")

	pages := map[string]func(fyne.App, *appstate.State) fyne.CanvasObject{
		"AdvancedSettings":  BuildAdvancedSettings,
		"AddIdentity":       BuildAddIdentity,
		"AddIdentityChoice": BuildAddIdentityChoice,
		"DeleteIdentity":    BuildDeleteIdentity,
		"AppSettings":       BuildAppSettings,
		"AddContact":        BuildAddContact,
		"Contacts":          BuildContacts,
		"Backup":            BuildBackup,
		"PreConnect":        BuildPreConnect,
		"Groups":            BuildGroups,
		"Console":           BuildConsole,
		"LockScreen":        BuildLockScreen,
		"Files":             BuildFiles,
		"CommandsHelp":      BuildCommandsHelp,
		"LangSettings":      BuildLangSettings,
		"QRSend":            BuildQRSend,
		"QRReceive":         BuildQRReceive,
		"ThemeSettings":     BuildThemeSettings,
		"Nuke":              BuildNuke,
		"LockSetup":         BuildLockSetup,
		"NetworkLog":        BuildNetworkLog,
		"Devices":           BuildDevices,
		"Restore":           BuildRestore,
		"Share":             BuildShare,
		"WizardLang":        BuildWizardLang,
		"PasswordIdentity": func(a fyne.App, st *appstate.State) fyne.CanvasObject {
			return BuildPasswordChange(a, st, passwordIdentity)
		},
		"PasswordDecoy": func(a fyne.App, st *appstate.State) fyne.CanvasObject {
			return BuildPasswordChange(a, st, passwordDuress)
		},
		"PasswordNet":     func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildPasswordChange(a, st, passwordNet) },
		"SendContactCard": func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildSendContactCard(a, st, room) },
		"RoomTab":         func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildRoomTab(a, st, room) },
		"ReinviteMember":  func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildReinviteMember(a, st, room) },
		"AddMember":       func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildAddMember(a, st, room) },
		"BanMember":       func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildBanMember(a, st, room) },
		"PromoteMember":   func(a fyne.App, st *appstate.State) fyne.CanvasObject { return BuildPromoteMember(a, st, room) },
	}
	for name, build := range pages {
		t.Run(name, func(t *testing.T) {
			h.t = t
			var obj fyne.CanvasObject
			h.ui(func() {
				h.st.Nav.Push(func() fyne.CanvasObject {
					obj = build(h.app, h.st)
					return obj
				})
				h.win.Resize(DefaultWindowSize)
			})
			if obj == nil {
				t.Fatal("page built a nil object")
			}
			if len(h.objects()) == 0 {
				t.Fatal("page shows nothing")
			}
			h.ui(func() { h.st.Nav.Pop() })
		})
	}
}

// markConnected makes the session look connected (an identity published
// on a running network) for the actions that need the network.
func (h *uiHarness) markConnected() {
	ctx, cancel := context.WithCancel(context.Background())
	h.t.Cleanup(cancel)
	h.st.ServiceCtx, h.st.ServiceCancel = ctx, cancel
}
