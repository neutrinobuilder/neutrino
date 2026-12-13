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
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// TestLeaveNetwork: A leaves a network of three with its network
// password. A keeps its DeviceID, gets a new file device key and a
// network of its own, and can show its network card; B and C receive
// the leave notice signed with A's former keys and detach A as left,
// saying so, not as silent, and keep it among the identity's known
// devices, asking the user whether it was them: "it was me" needs the
// leave code shown on A, five wrong codes close that answer. A wrong password, and a
// device alone, are refused.
func TestLeaveNetwork(t *testing.T) {
	nodes := newTestNetwork(t, 3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	before, _ := a.u.Devices()
	var lines []string
	b.dc.OnDetached = func(line string) { lines = append(lines, line) }
	b.u.Identity.AppendKnownDevice(keystore.DeviceRecord{DeviceID: before.DeviceID, Label: "A"})

	if err := a.dc.Leave("wrong-net-password", nil); !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	done := make(chan [2]int, 1)
	if err := a.dc.Leave(testNetPassword, func(acked, total int) { done <- [2]int{acked, total} }); err != nil {
		t.Fatal(err)
	}
	after, _ := a.u.Devices()
	if !bytes.Equal(after.DeviceID, before.DeviceID) || len(after.Siblings) != 0 || len(after.NetOrder) != 1 {
		t.Fatalf("after leaving: siblings %d, order %d", len(after.Siblings), len(after.NetOrder))
	}
	if after.DevicePrivKey().Equal(before.DevicePrivKey()) || bytes.Equal(after.NetKey.Ed, before.NetKey.Ed) {
		t.Fatal("file device key or network key not replaced")
	}
	if !a.u.NetworkSelfValid() {
		t.Fatal("the device is not valid in its own network")
	}
	card, err := a.u.NetworkCardEntry()
	if err != nil {
		t.Fatalf("network card after leaving: %v", err)
	}
	if err := b.u.CheckNetworkCard(ownEntry(t, c.u)); err == nil || !strings.Contains(err.Error(), "already in the network") {
		t.Fatalf("card of a sibling: %v", err)
	}
	select {
	case got := <-done:
		if got != [2]int{2, 2} {
			t.Fatalf("leave notice acknowledged by %d of %d", got[0], got[1])
		}
	case <-time.After(30 * time.Second):
		t.Fatal("leave notice never delivered")
	}
	for _, nd := range []*testNode{b, c} {
		d, _ := nd.u.Devices()
		for _, s := range d.Siblings {
			if bytes.Equal(s.DeviceID, before.DeviceID) {
				t.Fatal("A still among the siblings")
			}
		}
		if !d.LeftItself(before.DeviceID) {
			t.Fatal("A not detached as left")
		}
	}
	if err := b.u.CheckNetworkCard(card); err == nil || !strings.Contains(err.Error(), "left the network of this device") {
		t.Fatalf("card of a device that left: %v", err)
	}
	asks := b.u.LeftAsks()
	if len(asks) != 1 || !bytes.Equal(asks[0].DeviceID, before.DeviceID) || asks[0].Label != "A" || !strings.Contains(LeftLine(asks[0]), "A left the network of devices on") {
		t.Fatalf("B's question about A: %+v", asks)
	}
	code := after.LeaveCode
	if code == "" || asks[0].Code != code {
		t.Fatalf("leave code %q on A, %q on B", code, asks[0].Code)
	}
	if err := b.u.CheckLeftCode(b.path, before.DeviceID, "AAAAAAAA"); !errors.Is(err, keystore.ErrConfirmCode) {
		t.Fatalf("wrong leave code: %v", err)
	}
	if err := b.u.CheckLeftCode(b.path, before.DeviceID, strings.ToLower(code)); err != nil {
		t.Fatalf("right leave code: %v", err)
	}
	cs := c.u.LeftAsks()
	for i := 0; i < keymodel.ChallengeAttempts-1; i++ {
		if err := c.u.CheckLeftCode(c.path, before.DeviceID, "AAAAAAAA"); !errors.Is(err, keystore.ErrConfirmCode) {
			t.Fatalf("wrong leave code %d: %v", i, err)
		}
	}
	if err := c.u.CheckLeftCode(c.path, before.DeviceID, "AAAAAAAA"); !errors.Is(err, keymodel.ErrChallengeExhausted) {
		t.Fatalf("last wrong leave code: %v", err)
	}
	if err := c.u.CheckLeftCode(c.path, before.DeviceID, cs[0].Code); !errors.Is(err, keymodel.ErrChallengeExhausted) {
		t.Fatalf("right code after too many wrong ones: %v", err)
	}
	item := b.dc.LeftCosign(asks[0])
	if item.Check == nil || item.Check(code) != nil {
		t.Fatal("answer \"it was me\" does not check the leave code")
	}
	if line, err := item.Confirm(""); err != nil || !strings.Contains(line, "A stays valid") || len(b.u.LeftAsks()) != 0 {
		t.Fatalf("question not closed: %q %v", line, err)
	}
	known := false
	for _, r := range b.u.Identity.KnownDevicesSnapshot() {
		known = known || bytes.Equal(r.DeviceID, before.DeviceID)
	}
	if !known {
		t.Fatal("A forgotten in B's identity: it left on its own and stays in the identities it shares")
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "left the network") {
		t.Fatalf("B's lines: %q", lines)
	}
	if err := a.dc.Leave(testNetPassword, nil); !errors.Is(err, keystore.ErrNetLeaveAlone) {
		t.Fatalf("leaving alone: %v", err)
	}
}

// TestLeaveRepublishes: once out of its network, the device publishes
// its device hidden service for the new file device key, serves it, and
// dials through it.
func TestLeaveRepublishes(t *testing.T) {
	nodes := newTestNetwork(t, 2)
	a := nodes[0]
	var published ed25519.PrivateKey
	newLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { newLn.Close() })
	oldDial := a.dc.Dial
	dialed := false
	a.dc.Publish = func(_ context.Context, priv ed25519.PrivateKey) (net.Listener, DialFunc) {
		published = priv
		return newLn, func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = true
			return oldDial(ctx, network, addr)
		}
	}
	done := make(chan struct{})
	if err := a.dc.Leave(testNetPassword, func(int, int) { close(done) }); err != nil {
		t.Fatal(err)
	}
	<-done
	d, _ := a.u.Devices()
	if published == nil || !published.Equal(d.DevicePrivKey()) {
		t.Fatal("device hidden service not published for the new file device key")
	}
	if !dialed {
		t.Fatal("leave notice not dialed through the new service")
	}
	conn, err := net.Dial("tcp", newLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
