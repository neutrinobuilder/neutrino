package screens

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"path/filepath"
	"testing"

	_ "fyne.io/fyne/v2/test" // registers a test fyne.App (init()), needed by theme.New*ThemedResource

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/internal/client"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// newTestState builds a minimal appstate.State on a real keystore file
// in a temporary directory (keystore.CreateFile), its session unlocked,
// for the functions of this package that read st.KS without touching
// st.Win/st.Nav.
func newTestState(t *testing.T, username string) *appstate.State {
	t.Helper()
	ks, err := keystore.New(username)
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	duress, err := keystore.New(username + "-decoy")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	path := filepath.Join(t.TempDir(), "keystore")
	session, err := keystore.CreateFile(path, "test-password-of-file", "test-password-which-is-long1", "test-decoy-password-value", "test-network-password", ks, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	st := &appstate.State{KsPath: path}
	st.SetSession(session)
	return st
}

// newTestRoomState creates a *chat.RoomState with a "local" *client.Client
// (no remote dialer), enough for the functions of this package that read
// only plain Go state (OnlineSnapshot, ContentRelEstablished,
// PeerContentKeyFor, Cli.IsRemote/PQCSign), never a real WS connection.
func newTestRoomState(t *testing.T, myUsername string) *chat.RoomState {
	t.Helper()
	cli := client.New("127.0.0.1", 0, myUsername, "", false, client.DeviceAuth{
		VerifyMember: func([]byte, keymodel.Member) bool { return true },
	})
	return &chat.RoomState{Cli: cli, Ctx: context.Background(), MyUsername: myUsername, MyKey: testKey(myUsername)}
}

// testMember is the credentials of a device of identity pub, as a room's
// host shows them (keymodel.Member, encoded).
func testMember(t *testing.T, pub []byte) string {
	t.Helper()
	seed := sha256.Sum256(append([]byte("test-root:"), pub...))
	root, err := keymodel.RootFromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	dev, err := keymodel.GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, dev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: pub}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// testPub is a deterministic identity key per name, so each test member
// has its own key and homonyms can be built on purpose.
func testPub(name string) ed25519.PublicKey {
	seed := sha256.Sum256([]byte("test-identity:" + name))
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

// testKey is the member key of testPub(name).
func testKey(name string) shared.HexKey {
	return client.MemberKeyOf(testPub(name))
}
