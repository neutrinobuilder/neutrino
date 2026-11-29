package security

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

// dialRecorder is a transport whose DialContext records every address.
type dialRecorder struct {
	fakeTransport
	mu    sync.Mutex
	addrs []string
}

func (d *dialRecorder) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	return nil, errors.New("recorded")
}

// TestWarmupDialsEveryContact: a warm-up round opens a connection toward
// each contact's address, as cmdWarmupCircuits on desktop.
func TestWarmupDialsEveryContact(t *testing.T) {
	st, _ := newTestState(t, "alice")
	rec := &dialRecorder{}
	st.Transport = rec
	bob, _ := keystore.New("bob")
	card, err := bob.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.KS.AddContact(c)
	want := st.AddressFromPub(bob.IdentityPubKey())
	if want == "" {
		t.Fatal("no address for bob")
	}
	cfg := probeCfg
	cfg.ProbeRetryCount = 0
	prev := probeCfg
	SetProbeConfig(cfg)
	defer SetProbeConfig(prev)

	Warmup(context.Background(), st)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.addrs) == 0 || !strings.HasPrefix(rec.addrs[0], want) {
		t.Fatalf("warm-up dialed %q, want %s", rec.addrs, want)
	}
}
