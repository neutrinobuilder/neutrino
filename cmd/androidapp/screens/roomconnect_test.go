package screens

import (
	"context"
	"errors"
	"net"
	"neutrino/internal/transport"
	"testing"
	"time"
)

// isoTransport counts DialerForToken builds and which dialer each dial
// goes through.
type isoTransport struct {
	builds, generic, isolated int
	buildErr                  error
}

func (f *isoTransport) DialContext(context.Context, string, string) (net.Conn, error) {
	f.generic++
	return nil, errors.New("generic")
}
func (f *isoTransport) DialerForToken(context.Context, string) (func(context.Context, string, string) (net.Conn, error), error) {
	f.builds++
	if f.buildErr != nil {
		return nil, f.buildErr
	}
	return func(context.Context, string, string) (net.Conn, error) {
		f.isolated++
		return nil, errors.New("isolated")
	}, nil
}
func (f *isoTransport) AddHiddenService(context.Context, transport.ServiceKey) (net.Listener, string, string, error) {
	return nil, "", "", errors.New("unused")
}
func (f *isoTransport) AddIsolatedHiddenService(context.Context, transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	return nil, "", "", nil, errors.New("unused")
}
func (f *isoTransport) HasCircuits() bool             { return true }
func (f *isoTransport) ProxyAddr() string             { return "" }
func (f *isoTransport) HSHealthy() bool               { return true }
func (f *isoTransport) Restart(context.Context) error { return nil }
func (f *isoTransport) LogCh() <-chan string          { return nil }
func (f *isoTransport) Close() error                  { return nil }

// TestLazyIsolatedDialerBuildsOnFirstDial: the isolated dialer is built
// only at the first dial, once, and used for every dial.
func TestLazyIsolatedDialerBuildsOnFirstDial(t *testing.T) {
	tr := &isoTransport{}
	dial := lazyIsolatedDialer(context.Background(), tr, "gid")
	if tr.builds != 0 {
		t.Fatal("isolated dialer built before the first dial")
	}
	for i := 0; i < 2; i++ {
		dial(context.Background(), "tcp", "x.onion:80") //nolint:errcheck
	}
	if tr.builds != 1 || tr.isolated != 2 || tr.generic != 0 {
		t.Errorf("builds=%d isolated=%d generic=%d, want 1/2/0", tr.builds, tr.isolated, tr.generic)
	}
}

// TestLazyIsolatedDialerFallsBackToGeneric: an isolated dialer that
// cannot be built leaves the transport's generic one in use.
func TestLazyIsolatedDialerFallsBackToGeneric(t *testing.T) {
	tr := &isoTransport{buildErr: errors.New("no SAM")}
	dial := lazyIsolatedDialer(context.Background(), tr, "gid")
	for i := 0; i < 2; i++ {
		dial(context.Background(), "tcp", "x.i2p:80") //nolint:errcheck
	}
	if tr.builds != 1 || tr.generic != 2 || tr.isolated != 0 {
		t.Errorf("builds=%d generic=%d isolated=%d, want 1/2/0", tr.builds, tr.generic, tr.isolated)
	}
}

// TestPingWatchTwoMissesForceReconnect: one failed probe is tolerated,
// the second consecutive one declares the connection dead.
func TestPingWatchTwoMissesForceReconnect(t *testing.T) {
	var w pingWatch
	fail := errors.New("timeout")
	if w.dead(fail) {
		t.Fatal("first miss declared the connection dead")
	}
	if !w.dead(fail) {
		t.Fatal("second consecutive miss not declared dead")
	}
	if w.dead(fail) {
		t.Fatal("misses not reset after a reconnect")
	}
	if w.dead(nil) || w.dead(fail) {
		t.Fatal("a successful probe must reset the misses")
	}
}

// TestPingWatchDue: no probe while frames arrive, at most one probe per
// pingWatchdogInterval, and recent activity clears earlier misses.
func TestPingWatchDue(t *testing.T) {
	var w pingWatch
	now := time.Now()
	if w.due(now, now.Add(-time.Second)) {
		t.Fatal("probe due despite a frame just received")
	}
	idle := now.Add(-2 * pingWatchdogInterval)
	if w.due(now.Add(wakeScanInterval), idle) {
		t.Fatal("probe due less than pingWatchdogInterval after the last activity check")
	}
	if !w.due(now.Add(pingWatchdogInterval), idle) {
		t.Fatal("probe not due after pingWatchdogInterval without frames")
	}
	if w.due(now.Add(pingWatchdogInterval+wakeScanInterval), idle) {
		t.Fatal("second probe within pingWatchdogInterval")
	}
	w.dead(errors.New("timeout"))
	w.due(now.Add(3*pingWatchdogInterval), now.Add(3*pingWatchdogInterval))
	if w.dead(errors.New("timeout")) {
		t.Fatal("recent activity did not clear the earlier miss")
	}
}
