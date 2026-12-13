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

package indoor

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestRunSyncSameHostBusyPort: two instances on the same host, with
// TCPPort already taken, still find each other: each listens on the port
// it got and announces it.
func TestRunSyncSameHostBusyPort(t *testing.T) {
	if busy, err := net.Listen("tcp", ":"+strconv.Itoa(TCPPort)); err == nil {
		defer busy.Close()
	}

	savedListen, savedOpen, savedTargets := listenSession, openAnnounce, announceTargets
	defer func() { listenSession, openAnnounce, announceTargets = savedListen, savedOpen, savedTargets }()

	var mu sync.Mutex
	var udpAddrs []*net.UDPAddr
	openAnnounce = func() (*net.UDPConn, error) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		mu.Lock()
		udpAddrs = append(udpAddrs, c.LocalAddr().(*net.UDPAddr))
		mu.Unlock()
		return c, nil
	}
	announceTargets = func(*net.UDPAddr) []*net.UDPAddr {
		mu.Lock()
		defer mu.Unlock()
		return append([]*net.UDPAddr(nil), udpAddrs...)
	}

	root, err := testRoot()
	if err != nil {
		t.Fatal(err)
	}
	payloadA := SyncPayload{Device: testDeviceRecord("laptop-A")}
	payloadB := SyncPayload{Device: testDeviceRecord("phone-B")}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var gotByA, gotByB SyncPayload
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		gotByA, _, errA = RunSync(ctx, root, payloadA, noopTombstoneRound(), nil, nil)
	}()
	go func() {
		defer wg.Done()
		gotByB, _, errB = RunSync(ctx, root, payloadB, noopTombstoneRound(), nil, nil)
	}()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("RunSync: A %v, B %v", errA, errB)
	}
	if !bytes.Equal(gotByA.Device.DeviceID, payloadB.Device.DeviceID) || !bytes.Equal(gotByB.Device.DeviceID, payloadA.Device.DeviceID) {
		t.Fatal("the two instances did not exchange their payloads")
	}
}

// TestRunSyncOneWayAnnouncements: announcements reach only one device of
// the pair, and that device has the larger instance ID; it still dials
// the peer after DialGrace and the two exchange their payloads.
func TestRunSyncOneWayAnnouncements(t *testing.T) {
	savedListen, savedOpen, savedTargets, savedID := listenSession, openAnnounce, announceTargets, newInstanceID
	defer func() {
		listenSession, openAnnounce, announceTargets, newInstanceID = savedListen, savedOpen, savedTargets, savedID
	}()

	// A listens on its own loopback address, B on another: deaf is A's
	// announcement socket, whose announcements never reach B.
	var mu sync.Mutex
	var addrs []*net.UDPAddr
	listenSession = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	opened := make(chan struct{}, 2)
	openAnnounce = func() (*net.UDPConn, error) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		mu.Lock()
		addrs = append(addrs, c.LocalAddr().(*net.UDPAddr))
		mu.Unlock()
		opened <- struct{}{}
		return c, nil
	}
	announceTargets = func(local *net.UDPAddr) []*net.UDPAddr {
		mu.Lock()
		defer mu.Unlock()
		if len(addrs) < 2 || local.Port == addrs[0].Port {
			return nil // A's announcements are lost
		}
		return []*net.UDPAddr{addrs[0]} // B's reach A
	}
	ids := make(chan []byte, 2)
	ids <- bytes.Repeat([]byte{0xff}, 8) // A: the larger ID
	ids <- bytes.Repeat([]byte{0x00}, 8) // B
	newInstanceID = func() ([]byte, error) { return <-ids, nil }

	root, err := testRoot()
	if err != nil {
		t.Fatal(err)
	}
	payloadA := SyncPayload{Device: testDeviceRecord("laptop-A")}
	payloadB := SyncPayload{Device: testDeviceRecord("phone-B")}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var gotByA, gotByB SyncPayload
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotByA, _, errA = RunSync(ctx, root, payloadA, noopTombstoneRound(), nil, nil)
	}()
	<-opened // A takes the first ID and the first announcement socket
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotByB, _, errB = RunSync(ctx, root, payloadB, noopTombstoneRound(), nil, nil)
	}()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("RunSync: A %v, B %v", errA, errB)
	}
	if !bytes.Equal(gotByA.Device.DeviceID, payloadB.Device.DeviceID) || !bytes.Equal(gotByB.Device.DeviceID, payloadA.Device.DeviceID) {
		t.Fatal("the two instances did not exchange their payloads")
	}
}
