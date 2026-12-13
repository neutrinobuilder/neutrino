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
	"errors"
	"net"
	"neutrino/internal/keymodel"
	"strconv"
	"sync"
	"time"
)

// sessionResult is the outcome of ONE completed TCP session (success or
// failure), RunSync collects the first successful outcome, but also
// drains (without blocking) failed ones, to keep listening.
type sessionResult struct {
	payload SyncPayload
	full    bool
	err     error
}

// Event is a RunSync progress event, reported via onEvent to show it in
// Console, never blocking for the caller (onEvent runs on the same
// goroutine that emits it, so it must stay fast).
type Event struct {
	Kind   string // "listening" | "announcing" | "peer_found" | "session_failed" | "session_ok"
	Detail string
}

// RunSync runs an "indoor" synchronization window for the identity with
// root and payload (myPayload, typically the contact list plus
// its own DeviceRecord): listens for incoming TCP connections on TCPPort,
// or on a free port when TCPPort is busy, periodically announces its own
// IdentityHash and that port on the multicast group, and
// starts a session toward any matching announcement received, only when
// its own instance ID is the lower of the two, so a pair of devices runs
// one session. gate runs in every session past its handshake
// (RunSession). Returns on the FIRST successful session, with whether
// it exchanged the payloads (the caller merges the received payload,
// devicenet.MergeSyncData), or when ctx is cancelled or SyncWindow
// expires, whichever happens first; a session already past its handshake
// at that moment is waited for (it ends by its own deadline, which a
// gate waiting for the user extends). onEvent (optional)
// receives an Event for every significant step, for progress reporting in
// Console.
func RunSync(ctx context.Context, root *keymodel.RootKey, myPayload SyncPayload, round TombstoneRound, gate Gate, onEvent func(Event)) (SyncPayload, bool, error) {
	if root == nil {
		return SyncPayload{}, false, errors.New("indoor: missing identity root")
	}
	emit := func(kind, detail string) {
		if onEvent != nil {
			onEvent(Event{Kind: kind, Detail: detail})
		}
	}

	myHash := IdentityHash(root.Signer().Ed25519().Public().(ed25519.PublicKey))
	instanceID, err := newInstanceID()
	if err != nil {
		return SyncPayload{}, false, err
	}

	ctx, cancel := context.WithTimeout(ctx, SyncWindow)
	defer cancel()

	results := make(chan sessionResult, 64)
	// report never blocks: once the channel is full, only failures can
	// be pending, and the first success is already in it.
	report := func(r sessionResult) {
		select {
		case results <- r:
		default:
		}
	}
	var wg sync.WaitGroup

	// ── TCP listener (responder role: accepts whoever connects to us after
	// seeing our announcement) ──────────────────────────────────────
	ln, err := listenSession()
	if err != nil {
		return SyncPayload{}, false, err
	}
	defer ln.Close()

	// inbound holds the IP addresses that opened a session with this
	// device: a device that waits before dialing a peer skips it once
	// that peer has dialed this device.
	inbound := make(map[string]bool)
	var inboundMu sync.Mutex
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return SyncPayload{}, false, errors.New("indoor: listener without a TCP port")
	}
	myPort := tcpAddr.Port
	emit("listening", ln.Addr().String())

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed (ctx done, see below) or a fatal error
			}
			if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				inboundMu.Lock()
				inbound[a.IP.String()] = true
				inboundMu.Unlock()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				payload, full, err := RunSession(conn, 15*time.Second, root, myPayload, false, round, gate)
				report(sessionResult{payload: payload, full: full, err: err})
			}()
		}
	}()
	// Closes the listener when ctx is done, unblocking Accept().
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	// ── multicast discovery (periodic announce + listen) ────────────────
	udpConn, err := openAnnounce()
	if err != nil {
		return SyncPayload{}, false, err
	}
	defer udpConn.Close()

	seenAddrs := make(map[string]bool) // avoids multiple TCP attempts to the same address and port within the same window
	var seenMu sync.Mutex

	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, addr, err := udpConn.ReadFromUDP(buf)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				continue // read timeout, normal, re-check ctx and retry
			}
			pkt, err := DecodeAnnounce(buf[:n])
			if err != nil || pkt.Version != ProtocolVersion {
				continue
			}
			if bytes.Equal(pkt.InstanceID, instanceID) {
				continue // our own announcement (multicast loopback)
			}
			if !bytes.Equal(pkt.IdentityHash, myHash) {
				continue // different identity, not for us
			}
			if pkt.Port <= 0 || pkt.Port > 65535 {
				continue
			}
			key := net.JoinHostPort(addr.IP.String(), strconv.Itoa(pkt.Port))
			seenMu.Lock()
			already := seenAddrs[key]
			if !already {
				seenAddrs[key] = true
			}
			seenMu.Unlock()
			if already {
				continue
			}
			emit("peer_found", key)
			// One session per pair: the device with the smaller
			// instance ID dials at once; the other dials after
			// DialGrace, only if the peer has not dialed it meanwhile,
			// so the session starts even when announcements reach only
			// one of the two devices.
			wait := time.Duration(0)
			if bytes.Compare(instanceID, pkt.InstanceID) > 0 {
				wait = DialGrace
			}
			peerIP := addr.IP.String()
			wg.Add(1)
			go func(peerAddr string) {
				defer wg.Done()
				if wait > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(wait):
					}
					inboundMu.Lock()
					dialed := inbound[peerIP]
					inboundMu.Unlock()
					if dialed {
						return
					}
				}
				conn, err := net.DialTimeout("tcp", peerAddr, 5*time.Second)
				if err != nil {
					report(sessionResult{err: err})
					return
				}
				defer conn.Close()
				payload, full, err := RunSession(conn, 15*time.Second, root, myPayload, true, round, gate)
				report(sessionResult{payload: payload, full: full, err: err})
			}(key)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		announcePkt := AnnouncePacket{Version: ProtocolVersion, IdentityHash: myHash, InstanceID: instanceID, Port: myPort}
		raw, err := EncodeAnnounce(announcePkt)
		if err != nil {
			return
		}
		ticker := time.NewTicker(AnnounceInterval)
		defer ticker.Stop()
		emit("announcing", "")
		for {
			local, _ := udpConn.LocalAddr().(*net.UDPAddr)
			for _, dst := range announceTargets(local) {
				_, _ = udpConn.WriteToUDP(raw, dst)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	// ── waiting for the first usable outcome ───────────────────────────────────────
	var final SyncPayload
	var finalFull bool
	var finalErr error = errors.New("indoor: no peer found within the sync window")
	done := false
	take := func(r sessionResult) bool {
		if r.err != nil {
			emit("session_failed", r.err.Error())
			return false
		}
		emit("session_ok", "")
		final, finalFull, finalErr = r.payload, r.full, nil
		return true
	}
	for !done {
		select {
		case r := <-results:
			done = take(r)
		case <-ctx.Done():
			done = true
		}
	}
	cancel()
	wg.Wait()
	for finalErr != nil {
		select {
		case r := <-results:
			take(r)
			continue
		default:
		}
		break
	}
	return final, finalFull, finalErr
}

// listenSession, openAnnounce and announceTargets are the network side of
// discovery: where peers' sessions are accepted, the socket announcements
// go through, and where they are sent. On a real network: TCPPort on
// every interface, or a free port when it is busy, and the multicast
// group in both directions.
var (
	// newInstanceID is the random ID of one sync window, which decides
	// which device of a pair dials first.
	newInstanceID = func() ([]byte, error) {
		id := make([]byte, 8)
		_, err := rand.Read(id)
		return id, err
	}
	listenSession = func() (net.Listener, error) {
		if ln, err := net.Listen("tcp", ":"+strconv.Itoa(TCPPort)); err == nil {
			return ln, nil
		}
		return net.Listen("tcp", ":0")
	}
	openAnnounce = openMulticast
	// announceTargets receives the local address of the announcing
	// socket.
	announceTargets = func(*net.UDPAddr) []*net.UDPAddr {
		dst, err := net.ResolveUDPAddr("udp4", MulticastAddr)
		if err != nil {
			return nil
		}
		return []*net.UDPAddr{dst}
	}
)

// openMulticast opens a UDP socket joined to the discovery multicast
// group, usable both to receive (ReadFromUDP) and send (WriteToUDP)
// announcements, the same *net.UDPConn for both directions. nil as the
// interface joins the group on every available interface.
func openMulticast() (*net.UDPConn, error) {
	addr, err := net.ResolveUDPAddr("udp4", MulticastAddr)
	if err != nil {
		return nil, err
	}
	return net.ListenMulticastUDP("udp4", nil, addr)
}
