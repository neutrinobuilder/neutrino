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

package devicenet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

// enteringNode is a device alone in its own network, serving its device
// channel, reachable from nodes through their dialers.
func enteringNode(t *testing.T, label string, nodes ...*testNode) *testNode {
	t.Helper()
	path, u := newDeviceTestFile(t, label)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	e := &testNode{path: path, u: u, ln: ln}
	d, _ := u.Devices()
	addr := hex.EncodeToString(d.DevicePrivKey().Public().(ed25519.PublicKey))
	var dialer net.Dialer
	for _, nd := range nodes {
		prev := nd.dc.Dial
		nd.dc.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
			if host, _, _ := net.SplitHostPort(a); host == addr {
				return dialer.DialContext(ctx, network, ln.Addr().String())
			}
			return prev(ctx, network, a)
		}
	}
	e.dc = &Channel{
		Session:        u,
		KsPath:         path,
		Dial:           func(ctx context.Context, network, a string) (net.Conn, error) { return nil, errors.New("no dial") },
		AddressFromPub: func(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) },
		ServiceAddress: func(pub ed25519.PublicKey, _ []byte) string { return hex.EncodeToString(pub) },
	}
	go e.dc.serve(ln)
	return e
}

// entryCodes returns the prompts of the admitting and the entering
// device: each user types on one device the code the other shows; a
// prompt whose user does not see the other screen types wrong once and
// gives up.
func entryCodes(hostSees, entrantSees bool) (host, entrant IndoorPrompts) {
	toHost, toEntrant := make(chan string, 1), make(chan string, 1)
	ask := func(ch chan string, sees bool) func(string, bool) (string, error) {
		return func(_ string, wrong bool) (string, error) {
			if !sees {
				if wrong {
					return "", errors.New("gave up")
				}
				return "AAAAAAAA", nil
			}
			select {
			case c := <-ch:
				return c, nil
			case <-time.After(30 * time.Second):
				return "", errors.New("no code")
			}
		}
	}
	host = IndoorPrompts{ShowCode: func(c string) { toEntrant <- c }, AskCode: ask(toHost, hostSees)}
	entrant = IndoorPrompts{ShowCode: func(c string) { toHost <- c }, AskCode: ask(toEntrant, entrantSees)}
	return host, entrant
}

// TestNetworkEntry: E, alone in its own network, shows its network card;
// A reads it, the two codes are typed and E enters A's network, A first
// and E last, valid on both; the card is refused on a device with
// siblings.
func TestNetworkEntry(t *testing.T) {
	a := newTestNetwork(t, 1)[0]
	e := enteringNode(t, "E", a)
	card, err := e.dc.NetworkCard()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseNetworkCardURI(NetworkCardURI(card))
	if err != nil || !bytes.Equal(parsed.Entry.DeviceID, card.Entry.DeviceID) || parsed.Address != card.Address {
		t.Fatalf("card round trip: %v", err)
	}
	hostP, entrantP := entryCodes(true, true)
	type res struct {
		label string
		err   error
	}
	doneCh := make(chan res, 1)
	closeEntry := e.dc.OpenEntry(entrantP, func(l string, err error) { doneCh <- res{l, err} })
	defer closeEntry()
	// A's first connection stalls and the next one finds E not reachable
	// yet (a card just opened over Tor or I2P): E still enters.
	failures := flakyDial(t, &a.dc.Dial, 1)
	label, err := a.dc.AddDevice(context.Background(), parsed, testNetPassword, hostP)
	if err != nil || label != "E" {
		t.Fatalf("AddDevice: %q %v", label, err)
	}
	if *failures != -1 {
		t.Fatal("the entry did not go through the failed attempts")
	}
	r := <-doneCh
	if r.err != nil || r.label != "A" {
		t.Fatalf("entry: %q %v", r.label, r.err)
	}
	ad, _ := a.u.Devices()
	ed, _ := e.u.Devices()
	if len(ed.NetOrder) != 2 || !bytes.Equal(ed.NetOrder[0], ad.DeviceID) || !bytes.Equal(ed.NetOrder[1], ed.DeviceID) {
		t.Fatalf("E's order %x", ed.NetOrder)
	}
	if st, ok := e.u.SiblingStates()[string(ad.DeviceID)]; !ok || st != keystore.SiblingValid || !e.u.NetworkSelfValid() {
		t.Fatal("E is not valid in A's network")
	}
	if st, ok := a.u.SiblingStates()[string(ed.DeviceID)]; !ok || st != keystore.SiblingValid {
		t.Fatal("A does not hold E valid")
	}
	if _, err := e.dc.NetworkCard(); !errors.Is(err, keystore.ErrNetEntrySiblings) {
		t.Fatalf("card on a device with siblings: %v", err)
	}
}

// TestNetworkEntryCodeRequired: a device M of another network that got
// E's card cannot bring E into its network: E's user never sees M's code,
// so E takes nothing, and M, which never got E's code either, admits
// nobody.
func TestNetworkEntryCodeRequired(t *testing.T) {
	m := newTestNetwork(t, 1)[0]
	e := enteringNode(t, "E", m)
	card, err := e.dc.NetworkCard()
	if err != nil {
		t.Fatal(err)
	}
	hostP, entrantP := entryCodes(false, false)
	doneCh := make(chan error, 1)
	closeEntry := e.dc.OpenEntry(entrantP, func(_ string, err error) { doneCh <- err })
	defer closeEntry()
	if _, err := m.dc.AddDevice(context.Background(), card, testNetPassword, hostP); !errors.Is(err, ErrEntryNotConfirmed) {
		t.Fatalf("AddDevice: %v, want ErrEntryNotConfirmed", err)
	}
	if err := <-doneCh; err == nil {
		t.Fatal("entry ended without error")
	}
	if ed, _ := e.u.Devices(); len(ed.Siblings) != 0 || len(ed.NetOrder) != 1 {
		t.Fatalf("E took M's network: order %x", ed.NetOrder)
	}
	if md, _ := m.u.Devices(); len(md.Siblings) != 0 {
		t.Fatal("M admitted E")
	}
	// Without its code checked, E refuses any network a device sends.
	entries, _, _ := m.u.SiblingSyncEntries()
	if err := e.u.JoinNetwork(e.path, entries[0], entries); err == nil {
		t.Fatal("JoinNetwork without the host's code")
	}
}

// TestSiblingStateOfStranger: a device that is not a sibling has no
// network state, never the state of a valid sibling.
func TestSiblingStateOfStranger(t *testing.T) {
	a := newTestNetwork(t, 1)[0]
	e := enteringNode(t, "E", a)
	ed, _ := e.u.Devices()
	if st := a.u.SiblingStates()[string(ed.DeviceID)]; st != keystore.SiblingNone || st == keystore.SiblingValid {
		t.Fatalf("stranger's state %v", st)
	}
}
