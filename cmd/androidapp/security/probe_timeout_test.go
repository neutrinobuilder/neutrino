package security

import (
	"context"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

// blockingTransport is a transport whose dial ignores the context and
// waits for release, as a Tor dial toward a dead onion that outlasts the
// cycle; after release it succeeds at once.
type blockingTransport struct {
	fakeTransport
	release  chan struct{}
	returned atomic.Int32
}

func (b *blockingTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	<-b.release
	c1, c2 := net.Pipe()
	c2.Close()
	b.returned.Add(1)
	return c1, nil
}

// TestProbeTimeoutCountsUnreachable: a contact whose dial outlasts the
// cycle's timeout is reported unreachable and shown offline, never left
// out with its previous state; a late answer does not count it twice.
func TestProbeTimeoutCountsUnreachable(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bt := &blockingTransport{release: make(chan struct{})}
	st.Transport = bt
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
	st.SetContactOnline(bob.IdentityPubKey(), true)

	// The cycle's timeout comes from the context, earlier than the
	// configured one.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	online, offline := Once(ctx, st)
	if len(online) != 0 || !slices.Contains(offline, c.DisplayName()) {
		t.Fatalf("online %q offline %q: want %s unreachable", online, offline, c.DisplayName())
	}
	if on, known, _, _ := st.ContactStatus(bob.IdentityPubKey()); !known || on {
		t.Fatalf("bob online=%v known=%v: want offline", on, known)
	}

	// The late dial succeeds: the contact was already counted, its state
	// stays as set at the timeout of this cycle.
	close(bt.release)
	for bt.returned.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if on, _, _, _ := st.ContactStatus(bob.IdentityPubKey()); on {
		t.Fatal("late answer counted again")
	}
}
