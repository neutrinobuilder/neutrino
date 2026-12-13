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

package main

import (
	"context"
	"errors"
	"net"
	"testing"

	"neutrino/internal/transport"
)

// fakeNode is a transport.Transport whose dials always succeed through
// an in-memory pipe.
type fakeNode struct {
	dials  int
	closed bool
}

func (n *fakeNode) DialContext(context.Context, string, string) (net.Conn, error) {
	n.dials++
	c, _ := net.Pipe()
	return c, nil
}
func (n *fakeNode) DialerForToken(context.Context, string) (func(context.Context, string, string) (net.Conn, error), error) {
	return nil, errors.New("unused")
}
func (n *fakeNode) AddHiddenService(context.Context, transport.ServiceKey) (net.Listener, string, string, error) {
	return nil, "", "", errors.New("unused")
}
func (n *fakeNode) AddIsolatedHiddenService(context.Context, transport.ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	return nil, "", "", nil, errors.New("unused")
}
func (n *fakeNode) HasCircuits() bool             { return true }
func (n *fakeNode) ProxyAddr() string             { return "" }
func (n *fakeNode) HSHealthy() bool               { return true }
func (n *fakeNode) Restart(context.Context) error { return nil }
func (n *fakeNode) LogCh() <-chan string          { return nil }
func (n *fakeNode) Close() error                  { n.closed = true; return nil }

// closedAddr is a local address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestPodDialerFallsBackWhenParentProxyGone: once the parent's proxy no
// longer listens, the pod boots its own node and dials through it.
func TestPodDialerFallsBackWhenParentProxyGone(t *testing.T) {
	node := &fakeNode{}
	starts := 0
	start := func(context.Context, transport.Kind, transport.StartConfig) (transport.Transport, error) {
		starts++
		return node, nil
	}
	d := newPodDialer(context.Background(), closedAddr(t), transport.KindTor, start)

	if _, err := d.DialContext(context.Background(), "tcp", "x.onion:80"); err == nil {
		t.Fatal("dial through a vanished parent proxy succeeded")
	}
	if starts != 0 {
		t.Fatal("own node started before the parent proxy was found gone")
	}
	for i := 0; i < 2; i++ {
		if _, err := d.DialContext(context.Background(), "tcp", "x.onion:80"); err != nil {
			t.Fatalf("dial through own node: %v", err)
		}
	}
	if starts != 1 || node.dials != 2 {
		t.Errorf("starts=%d dials=%d, want one start and two dials", starts, node.dials)
	}
	d.close()
	if !node.closed {
		t.Error("own node not closed with the pod")
	}
}

// TestPodDialerKeepsLiveParentProxy: a failed dial through a proxy that
// still listens (the contact is offline) keeps using the parent's proxy.
func TestPodDialerKeepsLiveParentProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
	start := func(context.Context, transport.Kind, transport.StartConfig) (transport.Transport, error) {
		t.Error("own node started while the parent proxy listens")
		return nil, errors.New("no")
	}
	d := newPodDialer(context.Background(), ln.Addr().String(), transport.KindTor, start)
	for i := 0; i < 2; i++ {
		if _, err := d.DialContext(context.Background(), "tcp", "x.onion:80"); err == nil {
			t.Fatal("SOCKS dial through a closing listener succeeded")
		}
	}
}

// TestPodDialerNoProxyBootsOwnNode: no inherited proxy, the first dial
// boots the pod's own node.
func TestPodDialerNoProxyBootsOwnNode(t *testing.T) {
	node := &fakeNode{}
	d := newPodDialer(context.Background(), "", transport.KindI2P, func(context.Context, transport.Kind, transport.StartConfig) (transport.Transport, error) {
		return node, nil
	})
	if _, err := d.DialContext(context.Background(), "tcp", "x.i2p:80"); err != nil || node.dials != 1 {
		t.Fatalf("err=%v dials=%d", err, node.dials)
	}
}
