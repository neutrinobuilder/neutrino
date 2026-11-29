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

package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"neutrino/internal/keymodel"

	"neutrino/internal/client"
	serverhs "neutrino/internal/server"
)

// TestExpelRevokedDevice: once bob's device is no longer valid for his
// identity, the host disconnects it and alice receives user_left with
// reason device_revoked; the device can no longer enter, bob stays a
// member.
func TestExpelRevokedDevice(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	registry := serverhs.NewRoomRegistry()
	auth := newTestAuth(t)
	idA, _, _ := ed25519.GenerateKey(rand.Reader)
	idB, _, _ := ed25519.GenerateKey(rand.Reader)
	devA, devB := newTestDevice(t), newTestDevice(t)
	registry.AddMember("room-x", idA, "alice")
	auth.accept(devA, idA)
	registry.AddMember("room-x", idB, "bob")
	auth.accept(devB, idB)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() { _ = serverhs.RunOnListener(ctx, ln, registry, auth, nil, serverhs.ServerConfig{}) }()
	waitServing(t, "http://"+ln.Addr().String()+"/health")
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cliA := client.New(host, port, "alice", "room-x", false, auth.clientAuth(devA))
	if err := cliA.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cliB := client.New(host, port, "bob", "room-x", false, auth.clientAuth(devB))
	if err := cliB.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	readUntil(t, ctx, cliA, "user_joined")

	auth.revoked.Store(devB.ID(), true)
	left := readUntil(t, ctx, cliA, "user_left")
	if reason, _ := left["reason"].(string); reason != "device_revoked" {
		t.Fatalf("user_left reason %q", reason)
	}
	again := client.New(host, port, "bob", "room-x", false, auth.clientAuth(devB))
	if err := again.Connect(ctx); err == nil {
		t.Fatal("the revoked device entered again")
	}
	if len(registry.MemberIdentities("room-x")) != 2 {
		t.Fatal("bob is no longer a member")
	}
}

// TestHostStillValid: a member's client checks again, after the
// handshake, that the host's device is still valid for the host.
func TestHostStillValid(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	registry := serverhs.NewRoomRegistry()
	auth := newTestAuth(t)
	idA, _, _ := ed25519.GenerateKey(rand.Reader)
	devA := newTestDevice(t)
	registry.AddMember("room-h", idA, "alice")
	auth.accept(devA, idA)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { _ = serverhs.RunOnListener(ctx, ln, registry, auth, nil, serverhs.ServerConfig{}) }()
	waitServing(t, "http://"+ln.Addr().String()+"/health")
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var hostRevoked atomic.Bool
	ca := auth.clientAuth(devA)
	verify := ca.VerifyHost
	ca.VerifyHost = func(p keymodel.DevicePub) bool { return !hostRevoked.Load() && verify(p) }
	cli := client.New(host, port, "alice", "room-h", false, ca)
	if !cli.HostStillValid() {
		t.Fatal("not valid before any connection")
	}
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if !cli.HostStillValid() {
		t.Fatal("host not valid right after the handshake")
	}
	hostRevoked.Store(true)
	if cli.HostStillValid() {
		t.Fatal("host still valid once revoked")
	}
}

// TestRenameMemberAfterRootSubstitution: bob replaced his root; the host
// moves him to the new identity key, closes his session opened under the
// old one (alice sees device_revoked), and his device enters again under
// the new key.
func TestRenameMemberAfterRootSubstitution(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	registry := serverhs.NewRoomRegistry()
	auth := newTestAuth(t)
	idA, _, _ := ed25519.GenerateKey(rand.Reader)
	idB, _, _ := ed25519.GenerateKey(rand.Reader)
	idB2, _, _ := ed25519.GenerateKey(rand.Reader)
	devA, devB := newTestDevice(t), newTestDevice(t)
	registry.AddMember("room-r", idA, "alice")
	auth.accept(devA, idA)
	registry.AddMember("room-r", idB, "bob")
	auth.accept(devB, idB)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() { _ = serverhs.RunOnListener(ctx, ln, registry, auth, nil, serverhs.ServerConfig{}) }()
	waitServing(t, "http://"+ln.Addr().String()+"/health")
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cliA := client.New(host, port, "alice", "room-r", false, auth.clientAuth(devA))
	if err := cliA.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cliB := client.New(host, port, "bob", "room-r", false, auth.clientAuth(devB))
	if err := cliB.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	readUntil(t, ctx, cliA, "user_joined")

	auth.accept(devB, idB2)
	registry.RenameMember(idB, idB2)
	if _, ok := registry.Member("room-r", idB2); !ok {
		t.Fatal("bob is not a member under the new key")
	}
	if reason, _ := readUntil(t, ctx, cliA, "user_left")["reason"].(string); reason != "device_revoked" {
		t.Fatalf("user_left reason %q", reason)
	}
	again := client.New(host, port, "bob", "room-r", false, auth.clientAuth(devB))
	if err := again.Connect(ctx); err != nil {
		t.Fatalf("bob's device did not enter again under the new key: %v", err)
	}
}
