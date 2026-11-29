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
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"neutrino/androidapp/appstate"
	"strings"
	"sync"
	"testing"

	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// secondDeviceTransport reaches only the address second, served by srv.
type secondDeviceTransport struct {
	fakeTransport
	srv    *httptest.Server
	second string
}

func (f *secondDeviceTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(addr, f.second) {
		return nil, errors.New("unreachable")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
}

// TestOnceSendsRootRotateToEveryDevice: a contact with two valid devices
// at different addresses and a substitution of this identity's root
// still to confirm: the probe cycle sends root_rotate to the second
// device's own address, even with the contact's main address
// unreachable.
func TestOnceSendsRootRotateToEveryDevice(t *testing.T) {
	var mu sync.Mutex
	knocks := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		knocks[r.Host]++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	st, _ := newTestState(t, "alice")
	b1, b2 := twoDevicePeer(t, st)
	second := b2.OwnAddress()
	st.Transport = &secondDeviceTransport{srv: srv, second: second}
	st.KS.AddContact(peerContact(t, b1, keystore.Contact{Username: "bob", IdentityPub: b1.IdentityPubKey()}))
	if addrs := st.KS.ContactAddresses(b1.IdentityPubKey()); len(addrs) != 2 {
		t.Fatalf("bob's valid devices: %v, want two", addrs)
	}
	st.KS.RootRotationPendingContacts = [][]byte{b1.IdentityPubKey()}

	Once(t.Context(), st)
	mu.Lock()
	defer mu.Unlock()
	if knocks[second] == 0 {
		t.Fatal("root_rotate never sent to the second device")
	}
}

// allDevicesTransport reaches every address, all served by srv.
type allDevicesTransport struct {
	fakeTransport
	srv *httptest.Server
}

func (f *allDevicesTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
}

// twoDevicePeer returns two devices of an identity bob, the second
// restored from the 24 words, admitted by each other as two valid
// members of the sibling network do, both knowing st's
// identity as a contact.
func twoDevicePeer(t *testing.T, st *appstate.State) (*keystore.Keystore, *keystore.Keystore) {
	t.Helper()
	b1, _ := newPeer(t, st)
	words, err := b1.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	b2, err := keystore.ImportFromMnemonic(words, "bob")
	if err != nil {
		t.Fatal(err)
	}
	b2.AppendKnownDevice(b1.OwnDeviceRecord())
	b2.AdmitSiblingDevice(b1.OwnDeviceRecord())
	body, err := b2.SealKnockTo(b2.IdentityPubKey(), b1.OwnAddress(), shared.KnockPayload{Type: "device_sync"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b1.OpenKnock([]byte(body)); err != nil {
		t.Fatal(err)
	}
	b1.AdmitSiblingDevice(b2.OwnDeviceRecord())
	return b1, b2
}
