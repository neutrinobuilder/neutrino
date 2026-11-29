package netboot

import (
	"path/filepath"
	"testing"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/internal/config"
	"neutrino/internal/keystore"
	"neutrino/internal/transport"
)

func newSettingsState(t *testing.T) *appstate.State {
	t.Helper()
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	duress, err := keystore.New("decoy")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	raw, err := config.Marshal(config.Default())
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "keystore")
	u, err := keystore.CreateFile(path, "file-pw", "id-pw", "decoy-pw", "net-pw", ks, duress, raw)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	st := &appstate.State{KsPath: path}
	st.SetSession(u)
	return st
}

func TestSaveSettingsPersistsEncryptedAndApplies(t *testing.T) {
	st := newSettingsState(t)
	LoadSettings(st, "it")
	if st.Config.Lang != "it" {
		t.Errorf("Lang = %q, want it", st.Config.Lang)
	}
	next := st.Config
	next.InterfaceLockTimeout = "7m0s"
	next.TimeNukeTimeout = "2h0m0s"
	next.PingInterval = "45s"
	if err := SaveSettings(st, next); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if st.LockTimeout() != 7*time.Minute || st.NukeTimeout() != 2*time.Hour {
		t.Errorf("thresholds not applied: lock %v nuke %v", st.LockTimeout(), st.NukeTimeout())
	}

	u, ok, err := keystore.LoadAndUnlock(st.KsPath, "file-pw", "id-pw")
	if err != nil || !ok {
		t.Fatalf("LoadAndUnlock: ok=%v err=%v", ok, err)
	}
	reopened := &appstate.State{KsPath: st.KsPath}
	reopened.SetSession(u)
	LoadSettings(reopened, "it")
	if reopened.Config.PingInterval != "45s" || reopened.Config.InterfaceLockTimeout != "7m0s" {
		t.Errorf("settings not persisted: %+v", reopened.Config)
	}
}

func TestNetKind(t *testing.T) {
	for net, want := range map[string]transport.Kind{"tor": transport.KindTor, "i2p": transport.KindI2P, "": transport.KindTor, "x": transport.KindTor} {
		if got := NetKind(config.Config{Net: net}); got != want {
			t.Errorf("NetKind(%q) = %q, want %q", net, got, want)
		}
	}
}
