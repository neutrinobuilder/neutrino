package security

import (
	"context"
	"errors"
	"net"
	"neutrino/internal/transport"
	"path/filepath"
	"testing"

	"neutrino/androidapp/appstate"
	"neutrino/internal/keystore"
)

// fakeTransport implements transport.Transport for tests: DialContext
// always fails at once (no real network), so the fire-and-forget sends
// started by Dispatch (sendProbeAck) fail silently as against an
// unreachable peer. They do not affect the assertions, which only check
// the local state (keystore/appstate) updated BEFORE those goroutines.
type fakeTransport struct {
	hasCircuits bool
}

func (f *fakeTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errors.New("fakeTransport: dial not available in tests")
}

func (f *fakeTransport) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	return f.DialContext, nil
}

func (f *fakeTransport) AddHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", err
	}
	return ln, "fake-hidden-service.onion", ln.Addr().String(), nil
}

func (f *fakeTransport) AddIsolatedHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	ln, addr, local, err := f.AddHiddenService(ctx, priv)
	return ln, addr, local, f.DialContext, err
}

func (f *fakeTransport) HasCircuits() bool { return f.hasCircuits }

func (f *fakeTransport) ProxyAddr() string             { return "" }
func (f *fakeTransport) HSHealthy() bool               { return true }
func (f *fakeTransport) Restart(context.Context) error { return nil }

func (f *fakeTransport) LogCh() <-chan string { return nil }

func (f *fakeTransport) Close() error { return nil }

// newTestState builds a minimal appstate.State on a real keystore file
// in a temporary directory (keystore.CreateFile), its session unlocked.
// The returned password is the identity password.
func newTestState(t *testing.T, username string) (*appstate.State, string) {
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
	pwd := "test-password-which-is-long1"
	session, err := keystore.CreateFile(path, testPasswordFile, pwd, testDuressPassword, "test-network-password", ks, duress, nil)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	st := &appstate.State{
		KsPath:    path,
		Ctx:       context.Background(),
		Transport: &fakeTransport{},
		MyAddr:    "self-fake.onion",
	}
	st.SetSession(session)
	return st, pwd
}

const (
	testPasswordFile   = "test-password-of-file"
	testDuressPassword = "test-decoy-password-value"
)

// openTestSlot reopens the slot of st's file answering to the test file
// password and passwordIdentity; ok false when none does.
func openTestSlot(t *testing.T, st *appstate.State, passwordIdentity string) (*keystore.Keystore, bool) {
	t.Helper()
	u, ok, err := keystore.LoadAndUnlock(st.KsPath, testPasswordFile, passwordIdentity)
	if err != nil {
		t.Fatalf("LoadAndUnlock: %v", err)
	}
	if !ok {
		return nil, false
	}
	return u.Identity, true
}

// reloadTestIdentity reopens st's identity from disk with passwordIdentity.
func reloadTestIdentity(t *testing.T, st *appstate.State, passwordIdentity string) *keystore.Keystore {
	t.Helper()
	ks, ok := openTestSlot(t, st, passwordIdentity)
	if !ok {
		t.Fatal("the identity does not open with its password")
	}
	return ks
}
