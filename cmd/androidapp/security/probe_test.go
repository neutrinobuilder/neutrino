package security

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// TestMain replaces probeCfg with fast retries (2, 10ms) before the
// package's tests run: probeCfg.ProbeRetryCount/ProbeRetryDelayDuration()
// follow the REAL defaults of config.Default() (3 attempts, 20s delay),
// meant for the real Tor network, which would make each retry test tens of
// seconds slower with no gain in coverage.
func TestMain(m *testing.M) {
	SetProbeConfig(config.Config{ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	os.Exit(m.Run())
}

func TestDialWithRetrySucceedsOnFirstTry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	var dialer net.Dialer
	conn, err := dialWithRetry(t.Context(), dialer.DialContext, srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dialWithRetry: %v", err)
	}
	conn.Close()
}

// TestDialWithRetryNeedsAnswer: a connection accepted but never answered,
// as an I2P stream to a destination whose lease set is still cached,
// is not a reachable contact.
func TestDialWithRetryNeedsAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	var dialer net.Dialer
	if conn, err := dialWithRetry(t.Context(), dialer.DialContext, ln.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("a peer that never answers counted as reachable")
	}
}

func TestDialWithRetryExhaustsAttemptsAndReturnsLastErr(t *testing.T) {
	calls := 0
	wantErr := errors.New("simulated failure")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, wantErr
	}

	ctx, cancel := context.WithTimeout(t.Context(), probeCfg.ProbeRetryDelayDuration()*time.Duration(probeCfg.ProbeRetryCountOrDefault())+time.Second)
	defer cancel()

	_, err := dialWithRetry(ctx, dial, "127.0.0.1:1")
	if !errors.Is(err, wantErr) {
		t.Errorf("want error %v, got %v", wantErr, err)
	}
	if calls != probeCfg.ProbeRetryCountOrDefault() {
		t.Errorf("number of attempts = %d, want %d", calls, probeCfg.ProbeRetryCountOrDefault())
	}
}

func TestDialWithRetryStopsOnContextCancel(t *testing.T) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("always failed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := dialWithRetry(ctx, dial, "127.0.0.1:1")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
}

type fakeTransportCircuits struct {
	fakeTransport
	results []bool
	calls   int
}

func (f *fakeTransportCircuits) HasCircuits() bool {
	if f.calls >= len(f.results) {
		return f.results[len(f.results)-1]
	}
	v := f.results[f.calls]
	f.calls++
	return v
}

func TestHasCircuitsWithRetryTrueImmediately(t *testing.T) {
	tr := &fakeTransportCircuits{results: []bool{true}}
	if !hasCircuitsWithRetry(tr) {
		t.Error("want true at the first attempt")
	}
	if tr.calls != 1 {
		t.Errorf("calls to HasCircuits = %d, want 1", tr.calls)
	}
}

func TestHasCircuitsWithRetryFalseAfterAllAttempts(t *testing.T) {
	tr := &fakeTransportCircuits{results: []bool{false, false, false}}
	if hasCircuitsWithRetry(tr) {
		t.Error("want false after all attempts are used up")
	}
	if tr.calls != probeCfg.ProbeRetryCountOrDefault()+1 {
		t.Errorf("calls to HasCircuits = %d, want %d", tr.calls, probeCfg.ProbeRetryCountOrDefault()+1)
	}
}

func TestPostKnockReportsFailure(t *testing.T) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("no network available")
	}
	if postKnock(dial, "127.0.0.1:1", "payload") {
		t.Error("postKnock must return false if the dial fails")
	}
}

// TestSetProbeConfigUpdatesRetryBehavior checks that SetProbeConfig (the
// Advanced settings editor) reaches probeCfg.
func TestSetProbeConfigUpdatesRetryBehavior(t *testing.T) {
	defer SetProbeConfig(config.Config{ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	SetProbeConfig(config.Config{ProbeRetryCount: 5, ProbeRetryDelay: "10ms"})

	if got := probeCfg.ProbeRetryCountOrDefault(); got != 5 {
		t.Errorf("ProbeRetryCountOrDefault() = %d, want 5", got)
	}

	calls := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, errors.New("simulated failure")
	}
	_, _ = dialWithRetry(t.Context(), dial, "127.0.0.1:1")
	if calls != 5 {
		t.Errorf("calls to dial = %d, want 5 (ProbeRetryCount)", calls)
	}
}

func TestRunProbeLoopStopsOnContextCancel(t *testing.T) {
	defer SetProbeConfig(config.Config{ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	SetProbeConfig(config.Config{ActiveInterval: "1h", ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	st, _ := newTestState(t, "alice")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		RunProbeLoop(ctx, st)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunProbeLoop did not return after the context was cancelled")
	}
}

// TestRunProbeLoopFiresOnceOnEachTick covers the loop body (TryStartProbing
// guard, Console event, call to Once, StopProbing) with a very short
// interval; no contact in the address book, so each round of Once()
// returns at once.
func TestRunProbeLoopFiresOnceOnEachTick(t *testing.T) {
	defer SetProbeConfig(config.Config{ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	SetProbeConfig(config.Config{ActiveInterval: "20ms", ProbeRetryCount: 2, ProbeRetryDelay: "10ms"})
	st, _ := newTestState(t, "alice")
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	RunProbeLoop(ctx, st)
}

func TestSelfProbeNoopWithoutTransport(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.Transport = nil
	SelfProbe(t.Context(), st)
}

func TestSelfProbeNoopWithoutMyAddr(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.MyAddr = ""
	SelfProbe(t.Context(), st)
}

func TestSelfProbeNoopWithoutKeystore(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.KS = nil
	SelfProbe(t.Context(), st)
}

// TestSelfProbeReturnsOnContextCancelDuringRetry covers the
// "case <-ctx.Done(): return" branch of the retry loop: the dial always
// fails (fakeTransport), the first attempt is used up at once, then the
// context is cancelled before the retry delay (2s) ends. SelfProbe must
// return at once instead of waiting the whole delay.
func TestSelfProbeReturnsOnContextCancelDuringRetry(t *testing.T) {
	st, _ := newTestState(t, "alice")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		SelfProbe(ctx, st)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SelfProbe did not return after the context was cancelled during the retry delay")
	}
}

func TestCheckTorHealthNoTransportIsNoop(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.Transport = nil
	checkTorHealth(t.Context(), st)
}

func TestCheckTorHealthDownResetsTorIn(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.Transport = &fakeTransportCircuits{results: []bool{false, false, false}}
	st.SetTorIn()
	if !st.TorIn() {
		t.Fatal("precondition: TorIn must start true")
	}
	checkTorHealth(t.Context(), st)
	if st.TorOut() {
		t.Error("TorOut must be false when HasCircuits always fails")
	}
	if st.TorIn() {
		t.Error("TorIn must reset when circuits are down")
	}
}

// TestCheckTorHealthUpWithTorInFalseAttemptsSelfProbe covers the "circuits
// up, TorIn still false" branch: it tries a SelfProbe (fails silently
// against fakeTransport; the short ctx timeout keeps the test from lasting
// the whole retry delay).
func TestCheckTorHealthUpWithTorInFalseAttemptsSelfProbe(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.Transport = &fakeTransportCircuits{results: []bool{true}}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	checkTorHealth(ctx, st)
	if !st.TorOut() {
		t.Error("TorOut must be true when HasCircuits succeeds")
	}
}

func TestRunTorHealthLoopStopsOnContextCancel(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.Transport = nil
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		RunTorHealthLoop(ctx, st)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunTorHealthLoop did not return after the context was cancelled")
	}
}

func TestOnceNoContactsReturnsImmediately(t *testing.T) {
	st, _ := newTestState(t, "alice")
	Once(t.Context(), st)
}

func TestOnceMarksUnreachableContactOfflineAndFiresTick(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))

	ticked := 0
	st.SetOnContactsTick(func() { ticked++ })

	Once(t.Context(), st)

	if online, _, _, _ := st.ContactStatus(bobPub); online {
		t.Error("an unreachable contact (fakeTransport: dial always fails) must be offline after Once()")
	}
	if ticked == 0 {
		t.Error("FireContactsTick must be called at least once")
	}
}

// rawKnockListener starts a raw TCP listener answering 200 OK to any
// request, for the fire-and-forget knocks of this file.
func rawKnockListener(t *testing.T) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf)                                                     //nolint:errcheck
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")) //nolint:errcheck
			}()
		}
	}()
	return ln.Addr()
}

func TestSendProbePingPostsKnock(t *testing.T) {
	addr := rawKnockListener(t)
	toPub, _, _ := ed25519.GenerateKey(rand.Reader)
	myPub, _, _ := ed25519.GenerateKey(rand.Reader)
	var dialer net.Dialer
	// No assertion beyond "must not panic": sendProbePing is fire-and-forget
	// and the HTTP result is not visible to the caller; the test still covers
	// building the KnockPayload and the link to postKnockTagged.
	sendProbePing(stubSeal, dialer.DialContext, addr.String(), toPub, "alice", myPub, nil, "alice.onion")
}

func TestOnceNilKeystoreIsNoop(t *testing.T) {
	st, _ := newTestState(t, "alice")
	st.KS = nil
	Once(t.Context(), st)
}

// TestRunInitialThenTickerNoDoubleFire: with initialDelay equal to
// interval, the first period fires once, not twice.
func TestRunInitialThenTickerNoDoubleFire(t *testing.T) {
	var n atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	runInitialThenTicker(ctx, 100*time.Millisecond, 100*time.Millisecond, func() { n.Add(1) })
	if got := n.Load(); got != 1 {
		t.Fatalf("fired %d times in the first period, want 1", got)
	}
}

// stubSeal stands in for keystore.Keystore.SealKnockTo where only the
// sending is under test.
func stubSeal(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil }

// TestProbeEndAfterSessionClosed: a probe cycle or a knock still in
// flight when the session closes (/quit, nuke: KS nil) or another
// identity opens neither panics nor writes for the old identity.
func TestProbeEndAfterSessionClosed(t *testing.T) {
	st, _ := newTestState(t, "alice")
	ks := st.KS
	st.ClearSession()
	reportValidDevices(st, ks)
	st.RetryPendingInvites([]byte("any"))
	if Dispatch(t.Context(), st, shared.KnockPayload{Type: "probe_ack", GroupID: "g"}) {
		t.Error("knock dispatched with the session closed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	st2, _ := newTestState(t, "bob")
	if Dispatch(ctx, st2, shared.KnockPayload{GroupID: "g"}) {
		t.Error("room knock dispatched after the session's context ended")
	}
	if st.LastValidDevices != 0 {
		t.Errorf("LastValidDevices = %d, want 0", st.LastValidDevices)
	}
}
