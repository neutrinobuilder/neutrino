package netboot

import (
	"context"
	"errors"
	"net"
	"neutrino/internal/transport"
	"sync/atomic"
	"testing"
	"time"
)

// isolatedCountTransport publishes every hidden service on a local
// listener and counts the isolated ones.
type isolatedCountTransport struct {
	isolated atomic.Int32
}

func (f *isolatedCountTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errors.New("no dial in tests")
}

func (f *isolatedCountTransport) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	return f.DialContext, nil
}

func (f *isolatedCountTransport) AddHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", err
	}
	return ln, "fake.onion", ln.Addr().String(), nil
}

func (f *isolatedCountTransport) AddIsolatedHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	f.isolated.Add(1)
	ln, addr, local, err := f.AddHiddenService(ctx, priv)
	return ln, addr, local, f.DialContext, err
}

func (f *isolatedCountTransport) HasCircuits() bool             { return true }
func (f *isolatedCountTransport) ProxyAddr() string             { return "" }
func (f *isolatedCountTransport) HSHealthy() bool               { return true }
func (f *isolatedCountTransport) Restart(context.Context) error { return nil }
func (f *isolatedCountTransport) LogCh() <-chan string          { return nil }
func (f *isolatedCountTransport) Close() error                  { return nil }

// TestStartDeviceChannelRealIdentity: a real identity publishes the
// device hidden service and starts the channel once per network.
func TestStartDeviceChannelRealIdentity(t *testing.T) {
	st := newSettingsState(t)
	LoadSettings(st, "en")
	tr := &isolatedCountTransport{}
	st.Transport = tr
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startDeviceChannel(ctx, st)
	if st.Device == nil {
		t.Fatal("device channel not started on a real identity")
	}
	defer st.Device.Stop()
	startDeviceChannel(ctx, st)
	// The device hidden service is published in the background.
	deadline := time.Now().Add(5 * time.Second)
	for tr.isolated.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := tr.isolated.Load(); n != 1 {
		t.Fatalf("isolated hidden services = %d, want 1", n)
	}
}

// TestStartDeviceChannelDecoy: the decoy identity never publishes the
// device hidden service.
func TestStartDeviceChannelDecoy(t *testing.T) {
	st := newSettingsState(t)
	decoy, err := st.Session.PromoteDuress()
	if err != nil {
		t.Fatalf("PromoteDuress: %v", err)
	}
	st.SetSession(decoy)
	LoadSettings(st, "en")
	tr := &isolatedCountTransport{}
	st.Transport = tr

	startDeviceChannel(context.Background(), st)
	if st.Device != nil || tr.isolated.Load() != 0 {
		t.Fatal("device channel started on the decoy identity")
	}
}
