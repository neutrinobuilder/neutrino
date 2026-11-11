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
	"crypto/ed25519"
	"crypto/rand"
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
	announceTargets = func() []*net.UDPAddr {
		mu.Lock()
		defer mu.Unlock()
		return append([]*net.UDPAddr(nil), udpAddrs...)
	}

	_, identityPriv, err := ed25519.GenerateKey(rand.Reader)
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
		gotByA, errA = RunSync(ctx, identityPriv, payloadA, noopTombstoneRound(), nil)
	}()
	go func() {
		defer wg.Done()
		gotByB, errB = RunSync(ctx, identityPriv, payloadB, noopTombstoneRound(), nil)
	}()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("RunSync: A %v, B %v", errA, errB)
	}
	if !bytes.Equal(gotByA.Device.DeviceID, payloadB.Device.DeviceID) || !bytes.Equal(gotByB.Device.DeviceID, payloadA.Device.DeviceID) {
		t.Fatal("the two instances did not exchange their payloads")
	}
}
