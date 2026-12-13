package knock

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"neutrino/internal/transport"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/shared"
)

// closeSignalConn wraps a real net.Conn, signaling (via a channel, closed
// once) when Close() is invoked: lets the test observe WHEN the
// underlying TCP connection is actually closed, since resp.Body.Close()
// can't be inspected directly (Send builds its own http.Client internally,
// not injectable from outside).
type closeSignalConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignalConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// fakeTransport implements just enough of transport.Transport for Send:
// DialerForToken returns a dialer to a real local server, the TCP
// connection wrapped in closeSignalConn.
type fakeTransport struct {
	dialAddr string
	closed   chan struct{}
}

func (f *fakeTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, f.dialAddr)
	if err != nil {
		return nil, err
	}
	return &closeSignalConn{Conn: conn, closed: f.closed}, nil
}

func (f *fakeTransport) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	return f.DialContext, nil
}

func (f *fakeTransport) AddHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, error) {
	return nil, "", "", nil
}

func (f *fakeTransport) AddIsolatedHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	return nil, "", "", f.DialContext, nil
}

func (f *fakeTransport) HasCircuits() bool             { return true }
func (f *fakeTransport) ProxyAddr() string             { return "" }
func (f *fakeTransport) HSHealthy() bool               { return true }
func (f *fakeTransport) Restart(context.Context) error { return nil }
func (f *fakeTransport) LogCh() <-chan string          { return nil }
func (f *fakeTransport) Close() error                  { return nil }

// TestSendClosesResponseBodyImmediatelyOnRejectedAttempt checks that
// resp.Body.Close() runs right after a rejected attempt rather than only
// on function return: a defer inside the retry loop would run only on
// function exit, not on every iteration, leaving a rejected attempt's body
// open for the rest of the retries (up to 20s of backoff) instead of being
// closed as soon as it's no longer needed.
//
// Indirect but deterministic check: the test server responds 400 with
// "Connection: close" on the first attempt: net/http closes the
// underlying TCP connection as soon as the body is fully read and closed
// by its receiver (never before). If Send closes the body right after the
// first attempt, the connection closes within a short window; if it does
// so only on function return, it wouldn't close for the first 20s
// backoff: well past the test's wait window.
func TestSendClosesResponseBodyImmediatelyOnRejectedAttempt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Non-empty body: with Content-Length:0 the Transport has nothing
		// to drain and can free the connection even without an explicit
		// caller Close(), masking the check, with real pending bytes, the
		// connection stays open until resp.Body is read/closed.
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusBadRequest)
		w.Write(make([]byte, 64*1024))
	}))
	defer srv.Close()

	tr := &fakeTransport{dialAddr: srv.Listener.Addr().String(), closed: make(chan struct{})}

	targetPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey (target): %v", err)
	}
	myPriv := testSeal

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Send(ctx, tr, "test-token", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"})
	}()

	select {
	case <-tr.closed:
		// expected: the first attempt's connection closes immediately,
		// well before the first 20s backoff.
	case err := <-done:
		t.Fatalf("Send already returned (%v) before the connection closed, test precondition not met", err)
	case <-time.After(3 * time.Second):
		t.Fatal("the body/connection of the first attempt did not close within 3s: resp.Body.Close() does not happen right after a failed attempt")
	}

	cancel()
	<-done // lets the goroutine exit immediately (ctx.Done() in the retry loop) instead of leaving it hanging
}

// plainDialTransport is like fakeTransport but without the close
// instrumentation, used by the tests below that don't check connection
// timing, only Send's outcome.
type plainDialTransport struct {
	dialAddr string
	dialErr  error
}

func (f *plainDialTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, f.dialAddr)
}

func (f *plainDialTransport) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	return f.DialContext, nil
}

func (f *plainDialTransport) AddHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, error) {
	return nil, "", "", nil
}

func (f *plainDialTransport) AddIsolatedHiddenService(ctx context.Context, priv transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	return nil, "", "", f.DialContext, nil
}

func (f *plainDialTransport) HasCircuits() bool             { return true }
func (f *plainDialTransport) ProxyAddr() string             { return "" }
func (f *plainDialTransport) HSHealthy() bool               { return true }
func (f *plainDialTransport) Restart(context.Context) error { return nil }
func (f *plainDialTransport) LogCh() <-chan string          { return nil }
func (f *plainDialTransport) Close() error                  { return nil }

// testSeal stands in for keystore.Keystore.SealKnockTo: these tests cover
// the delivery and its retries, never the knock's content.
var testSeal Sealer = func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil }

func genEd25519Keys(t *testing.T) (pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestSendSucceedsOnFirstAcceptedAttempt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	tr := &plainDialTransport{dialAddr: srv.Listener.Addr().String()}

	err := Send(context.Background(), tr, "tok", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"})
	if err != nil {
		t.Fatalf("Send with a 202 answer = %v, want nil", err)
	}
}

func TestSendDialerForTokenErrorIsWrapped(t *testing.T) {
	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	dialErr := errors.New("no circuit available")
	tr := &plainDialTransport{dialErr: dialErr}

	err := Send(context.Background(), tr, "tok", "127.0.0.1:1", targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"})
	if err == nil || !errors.Is(err, dialErr) {
		t.Fatalf("Send = %v, want an error wrapping %v", err, dialErr)
	}
	if !strings.Contains(err.Error(), "isolated dialer") {
		t.Errorf("error = %q, want the 'isolated dialer' prefix", err.Error())
	}
}

func TestSendSealErrorWrapped(t *testing.T) {
	sealErr := errors.New("no device at that address")
	seal := Sealer(func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "", sealErr })
	targetPub, _ := genEd25519Keys(t)
	tr := &plainDialTransport{}

	err := Send(context.Background(), tr, "tok", "127.0.0.1:1", targetPub, seal, shared.KnockPayload{FromUsername: "alice"})
	if err == nil || !errors.Is(err, sealErr) || !strings.Contains(err.Error(), "knock seal") {
		t.Fatalf("Send with a failing seal = %v, want a 'knock seal: ...' error", err)
	}
}

func TestSendContextCanceledDuringBackoffReturnsCtxErr(t *testing.T) {
	orig := knockCfg
	cfg := orig
	cfg.KnockRetryDelay = "50ms"
	SetKnockConfig(cfg)
	defer SetKnockConfig(orig)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	tr := &plainDialTransport{dialAddr: srv.Listener.Addr().String()}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	err := Send(ctx, tr, "tok", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Send with ctx expired during the backoff = %v, want context.DeadlineExceeded", err)
	}
}

func TestSendRetriesUntilWindowThenReturnsRejectedError(t *testing.T) {
	orig := knockCfg
	cfg := orig
	cfg.KnockRetryDelay = "10ms"
	SetKnockConfig(cfg)
	defer SetKnockConfig(orig)
	origWindow := sendWindow
	sendWindow = 200 * time.Millisecond
	defer func() { sendWindow = origWindow }()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	tr := &plainDialTransport{dialAddr: srv.Listener.Addr().String()}

	start := time.Now()
	err := Send(context.Background(), tr, "tok", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"})
	if err == nil {
		t.Fatal("Send with repeated rejections = nil, want an error")
	}
	if !strings.Contains(err.Error(), "knock rejected") {
		t.Errorf("error = %q, want 'knock rejected'", err.Error())
	}
	if n := attempts.Load(); n < 3 {
		t.Errorf("the server saw %d attempts, want at least 3 within the window", n)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Send returned after %v, past the window", elapsed)
	}
}

func TestSendRetriesUntilAccepted(t *testing.T) {
	orig := knockCfg
	cfg := orig
	cfg.KnockRetryDelay = "10ms"
	SetKnockConfig(cfg)
	defer SetKnockConfig(orig)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 5 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	tr := &plainDialTransport{dialAddr: srv.Listener.Addr().String()}

	if err := Send(context.Background(), tr, "tok", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"}); err != nil {
		t.Fatalf("Send = %v, want nil at the fifth attempt", err)
	}
	if n := attempts.Load(); n != 5 {
		t.Errorf("the server saw %d attempts, want 5", n)
	}
}

func TestSendOnceMakesOneAttempt(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	targetPub, _ := genEd25519Keys(t)
	myPriv := testSeal
	tr := &plainDialTransport{dialAddr: srv.Listener.Addr().String()}

	if err := SendOnce(context.Background(), tr, "tok", srv.Listener.Addr().String(), targetPub, myPriv, shared.KnockPayload{FromUsername: "alice"}); err == nil {
		t.Fatal("SendOnce with a rejection = nil, want an error")
	}
	if n := attempts.Load(); n != 1 {
		t.Errorf("the server saw %d attempts, want 1", n)
	}
}
