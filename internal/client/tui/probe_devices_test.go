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

package tui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"

	"github.com/charmbracelet/x/ansi"
)

// TestProbeSendsRootRotateToEveryDevice: a contact with two valid
// devices at different addresses and a substitution of this identity's
// root still to confirm: the probe cycle sends root_rotate to the second
// device's own address, even with the contact's main address unreachable.
func TestProbeSendsRootRotateToEveryDevice(t *testing.T) {
	var mu sync.Mutex
	knocks := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		knocks[r.Host]++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "main.onion") {
			return nil, errors.New("unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	myPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		dialTor:       dial,
		myUsername:    "alice",
		myIdentityPub: myPub,
		sealKnockFn:   func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil },
		contacts: []ContactInfo{{
			Username:    "bob",
			IdentityPub: bobPub,
			NetAddr:     "main.onion",
		}},
		contactAddresses:     func([]byte) []string { return []string{"main.onion", "second.onion"} },
		rootRotationPending:  func() ([][]byte, [][]byte) { return [][]byte{bobPub}, nil },
		probeContactsTimeout: 5 * time.Second,
		knockHttpTimeout:     5 * time.Second,
		probeRetryCount:      1,
	}
	msg := m.probeContacts(0, true)()
	if r, ok := msg.(probeResultMsg); !ok || len(r.results) != 1 || r.results[0].online {
		t.Fatalf("probe result %+v: want bob offline at the main address", msg)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := knocks["second.onion"]
		mu.Unlock()
		if got > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("root_rotate never sent to the second device")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestProbeTimeoutCountsUnreachable: a contact whose dial outlasts the
// cycle's timeout (a dead onion on Tor) is reported unreachable, never
// left out of the results.
func TestProbeTimeoutCountsUnreachable(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-release // ignores ctx, as a Tor dial that does not honour it
		return nil, errors.New("closed")
	}
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	myPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := model{
		dialTor:              dial,
		myUsername:           "alice",
		myIdentityPub:        myPub,
		sealKnockFn:          func(ed25519.PublicKey, string, shared.KnockPayload) (string, error) { return "{}", nil },
		contacts:             []ContactInfo{{Username: "bob", IdentityPub: bobPub, NetAddr: "dead.onion"}},
		rootRotationPending:  func() ([][]byte, [][]byte) { return nil, nil },
		probeContactsTimeout: 200 * time.Millisecond,
		knockHttpTimeout:     time.Second,
		probeRetryCount:      1,
	}
	msg := m.probeContacts(0, false)()
	r, ok := msg.(probeResultMsg)
	if !ok || len(r.results) != 1 || r.results[0].online || !bobPub.Equal(ed25519.PublicKey(r.results[0].netPub)) {
		t.Fatalf("probe result %+v: want bob unreachable", msg)
	}
}

// TestNetDevicesOrder: /dev-list shows first the current situation
// (the identity's devices, then the sibling devices), then the help: how
// a new device enters the network, loss and theft, the devices missing.
func TestNetDevicesOrder(t *testing.T) {
	m := model{
		siblingDevices: func() []SiblingInfo {
			return []SiblingInfo{{DeviceID: []byte{1, 2, 3, 4, 5, 6, 7, 8}, Label: "phone", LastSeen: time.Now()}}
		},
		ownSummary:          func() keystore.OwnSummary { return keystore.OwnSummary{Valid: 1, Threshold: 2, Mine: keymodel.Valid} },
		rootRotationPending: func() ([][]byte, [][]byte) { return nil, nil },
		lastTermW:           200,
		lastTermH:           80,
	}
	msg, ok := m.cmdDevices()().(localDisplayMsg)
	if !ok {
		t.Fatal("no popup")
	}
	text := ansi.Strip(msg.text)
	sib := strings.Index(text, i18n.T("tui.siblings_list_title"))
	add := strings.Index(text, i18n.T("devices.add_title"))
	ident := strings.Index(text, i18n.T("devices.identity_title"))
	missing := strings.Index(text, devicenet.MissingLine(1, 2)[:20])
	if sib < 0 || add < 0 || ident < 0 || missing < 0 || !(ident < sib && sib < add && add < missing) {
		t.Fatalf("order identity %d, siblings %d, add %d, missing %d:\n%s", ident, sib, add, missing, text)
	}
	if !strings.Contains(msg.text, "/dev-confirm") || !strings.Contains(msg.text, "/net-indoor-sync") {
		t.Fatalf("steps missing:\n%s", msg.text)
	}
}

// TestDevListPickBetweenSituationAndHelp: with devices to tell the state
// of, /dev-list shows the situation, then the devices to pick, then the
// help.
func TestDevListPickBetweenSituationAndHelp(t *testing.T) {
	m := model{
		ownSummary: func() keystore.OwnSummary { return keystore.OwnSummary{Valid: 2, Threshold: 2, Mine: keymodel.Valid} },
		ownDevices: func() []keystore.OwnDevice {
			return []keystore.OwnDevice{{ID: keymodel.KeyID{2}, Label: "oldpredator", State: keymodel.Valid}}
		},
		requestRemoval:      func(keymodel.KeyID, keymodel.RemovalKind, time.Time) error { return nil },
		rootRotationPending: func() ([][]byte, [][]byte) { return nil, nil },
		lastTermW:           200,
		lastTermH:           200,
	}
	if cmd := m.cmdDevices(); cmd != nil {
		t.Fatal("picker not opened")
	}
	text, ok := m.renderDeviceRemove()
	if !ok {
		t.Fatal("nothing drawn")
	}
	text = ansi.Strip(text)
	ident := strings.Index(text, i18n.T("devices.identity_title"))
	pick := strings.Index(text, i18n.T("devices.pick_title"))
	add := strings.Index(text, i18n.T("devices.add_title"))
	if ident < 0 || pick < 0 || add < 0 || !(ident < pick && pick < add) {
		t.Fatalf("order identity %d, pick %d, add %d:\n%s", ident, pick, add, text)
	}
}

// TestDialWithRetryNeedsAnswer: a contact counts as reachable only once
// its server answers on the connection; a connection accepted but never
// answered, as an I2P stream to a destination whose lease set is still
// cached, uses up the attempts and fails.
func TestDialWithRetryNeedsAnswer(t *testing.T) {
	var dialer net.Dialer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	conn, err := dialWithRetry(t.Context(), dialer.DialContext, "tcp", srv.Listener.Addr().String(), 10*time.Millisecond, 2)
	if err != nil {
		t.Fatalf("answering peer: %v", err)
	}
	conn.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := 0
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted++
			mu.Unlock()
			c.Close()
		}
	}()
	if conn, err := dialWithRetry(t.Context(), dialer.DialContext, "tcp", ln.Addr().String(), 10*time.Millisecond, 2); err == nil {
		conn.Close()
		t.Fatal("a peer that never answers counted as reachable")
	}
	mu.Lock()
	defer mu.Unlock()
	if accepted != 2 {
		t.Errorf("attempts = %d, want 2", accepted)
	}
}
