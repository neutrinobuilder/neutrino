package knock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestPostSealedRetried: the member_danger knock reaches a device whose
// address is not reachable on the first attempts.
func TestPostSealedRetried(t *testing.T) {
	orig := knockCfg
	cfg := orig
	cfg.KnockRetryDelay = "10ms"
	SetKnockConfig(cfg)
	defer SetKnockConfig(orig)

	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	var attempts atomic.Int32
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if attempts.Add(1) <= 2 {
			return nil, errors.New("circuit not ready")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if err := PostSealed(context.Background(), dial, "peer.onion", "sealed"); err != nil {
		t.Fatalf("PostSealed: %v", err)
	}
	if n := attempts.Load(); n != 3 {
		t.Errorf("%d attempts, want 3", n)
	}
	if s, _ := got.Load().(string); s != "sealed" {
		t.Errorf("device received %q, want the sealed body", s)
	}
}

// TestPostSealedGivesUp: past the window an unreachable device ends the
// retries with an error.
func TestPostSealedGivesUp(t *testing.T) {
	orig := knockCfg
	cfg := orig
	cfg.KnockRetryDelay = "10ms"
	SetKnockConfig(cfg)
	defer SetKnockConfig(orig)
	origWindow := sendWindow
	sendWindow = 100 * time.Millisecond
	defer func() { sendWindow = origWindow }()

	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unreachable") }
	start := time.Now()
	if err := PostSealed(context.Background(), dial, "peer.onion", "sealed"); err == nil {
		t.Fatal("PostSealed succeeded toward an unreachable device")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %v, want about the 100ms window", d)
	}
}
