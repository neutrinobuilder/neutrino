// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package security

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/transport"
)

// stuckDialTransport has circuits, and its dials hang until released:
// a self-check that never gets through.
type stuckDialTransport struct {
	fakeTransport
	dialing chan struct{}
	release chan struct{}
}

func (s *stuckDialTransport) DialerForToken(context.Context, string) (func(context.Context, string, string) (net.Conn, error), error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case s.dialing <- struct{}{}:
		default:
		}
		select {
		case <-s.release:
		case <-ctx.Done():
		}
		return nil, context.Canceled
	}, nil
}

// TestHealthDrawsBeforeSelfCheck: out and H.S. are drawn as soon as they
// are known, while the self-check toward our own address is still
// running, not once it ends.
func TestHealthDrawsBeforeSelfCheck(t *testing.T) {
	st, _ := newTestState(t, "alice")
	sk, err := st.KS.ModelServiceKey()
	if err != nil {
		t.Fatalf("ModelServiceKey: %v", err)
	}
	st.MyAddr = transport.AddressOf(transport.KindTor, sk.Sign.Public().(ed25519.PublicKey), nil)
	tr := &stuckDialTransport{fakeTransport: fakeTransport{hasCircuits: true}, dialing: make(chan struct{}, 1), release: make(chan struct{})}
	st.Transport = tr
	cfg := config.Default()
	cfg.SelfKnockTimeout = "30s"
	prev := probeCfg
	SetProbeConfig(cfg)
	defer SetProbeConfig(prev)

	ticks := make(chan struct{}, 4)
	st.SetOnNetworkTick(func() { ticks <- struct{}{} })
	done := make(chan struct{})
	go func() {
		checkTorHealth(context.Background(), st)
		close(done)
	}()
	select {
	case <-tr.dialing:
	case <-time.After(10 * time.Second):
		t.Fatal("the self-check never dialed")
	}
	select {
	case <-ticks:
	case <-time.After(2 * time.Second):
		t.Fatal("indicators not drawn while the self-check runs")
	}
	if !st.TorOut() {
		t.Fatal("out not up")
	}
	close(tr.release)
	<-done
}

// TestSelfProbeLogsFailure: a failed self-check is written in the
// network log with its attempt and error, once while it fails the same
// way.
func TestSelfProbeLogsFailure(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	selfProbeLast.mu.Lock()
	selfProbeLast.msg = ""
	selfProbeLast.mu.Unlock()
	st, _ := newTestState(t, "alice")
	sk, err := st.KS.ModelServiceKey()
	if err != nil {
		t.Fatalf("ModelServiceKey: %v", err)
	}
	st.MyAddr = transport.AddressOf(transport.KindTor, sk.Sign.Public().(ed25519.PublicKey), nil)
	cfg := config.Default()
	prev := probeCfg
	SetProbeConfig(cfg)
	defer SetProbeConfig(prev)

	count := func() int {
		n := 0
		for _, l := range st.NetworkLogLines() {
			if strings.Contains(l, "in: check toward our own address failed (attempt 1/3)") && strings.Contains(l, "dial not available in tests") {
				n++
			}
		}
		return n
	}
	SelfProbe(context.Background(), st)
	SelfProbe(context.Background(), st)
	if got := count(); got != 1 {
		t.Fatalf("failure written %d times, want once:\n%s", got, strings.Join(st.NetworkLogLines(), "\n"))
	}
}

// serverTransport dials every address to one local HTTP server.
type serverTransport struct {
	fakeTransport
	addr string
}

func (s *serverTransport) DialerForToken(context.Context, string) (func(context.Context, string, string) (net.Conn, error), error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.addr)
	}, nil
}

// TestSelfProbeNon202Fails: an answer other than 202 (here the rate
// limit) is a failed check, written in the network log with its code.
func TestSelfProbeNon202Fails(t *testing.T) {
	i18n.SetActive(i18n.LangEN)
	selfProbeLast.mu.Lock()
	selfProbeLast.msg = ""
	selfProbeLast.mu.Unlock()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	st, _ := newTestState(t, "alice")
	sk, err := st.KS.ModelServiceKey()
	if err != nil {
		t.Fatalf("ModelServiceKey: %v", err)
	}
	st.MyAddr = transport.AddressOf(transport.KindTor, sk.Sign.Public().(ed25519.PublicKey), nil)
	st.Transport = &serverTransport{addr: srv.Listener.Addr().String()}
	SelfProbe(context.Background(), st)
	for _, l := range st.NetworkLogLines() {
		if strings.Contains(l, "in: check toward our own address failed (attempt 1/3): HTTP 429") {
			return
		}
	}
	t.Fatalf("HTTP 429 not reported:\n%s", strings.Join(st.NetworkLogLines(), "\n"))
}
