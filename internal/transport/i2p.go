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

package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"neutrino/internal/i18n"
	"neutrino/internal/i2pnode"
	"neutrino/internal/shared"
)

// i2pTransport implements Transport on top of a local i2pd process
// (managed by internal/i2pnode, embedded on linux/amd64, a system
// daemon elsewhere), spoken via the SAM API (a text bridge, a
// line-based protocol over TCP). This file deals only with the SAM
// protocol (sessions, destinations, dial/accept) and the Transport
// interface; the i2pd process's lifecycle lives entirely in
// i2pnode.Node.
type i2pTransport struct {
	node *i2pnode.Node
	// samBridgeAddr: node.SAMAddr(), read once at construction (never
	// changes for the i2pd process's lifetime), avoids requiring a real
	// *i2pnode.Node just to exercise the SAM protocol in this package's
	// tests (i2p_test.go), which can build an *i2pTransport by hand with
	// only this field set.
	samBridgeAddr string

	mu        sync.Mutex
	sessions  []net.Conn       // control connections that keep open SAM sessions alive
	hostSess  string           // "host" session ID (created by AddHiddenService), "" if none
	cliSess   string           // session ID used for outbound dials when there's no host yet
	listeners []*fanInListener // one per AddHiddenService, closed by Close()
	// lastDialFailed: outcome of the LAST STREAM CONNECT observed on
	// DialContext (never touched by DialerForToken, a separate isolated
	// session, see HasCircuits). SAM v3 exposes no tunnel status query
	// equivalent to Tor's control port "GETINFO circuit-status" (i2pd
	// only has it on I2PControl, a separate JSON-RPC service not
	// integrated here), an actual successful/failed dial remains the
	// most direct signal available without building that integration
	// from scratch.
	lastDialFailed bool
	// tokSess: the isolated SAM session of each DialerForToken session ID,
	// created once and reused for the transport's lifetime (i2pd refuses a
	// second SESSION CREATE with an ID already in use, DUPLICATED_ID).
	tokSess map[string]*tokenSession
}

// tokenSession is one DialerForToken session: done closes when its
// SESSION CREATE has answered, err is its outcome.
type tokenSession struct {
	done chan struct{}
	err  error
}

func startI2P(ctx context.Context, cfg StartConfig) (Transport, error) {
	if cfg.OnProgress != nil {
		cfg.OnProgress(0)
	}
	// i2pd exposes no granular progress signal like Tor's "Bootstrapped
	// N%": the SAM bridge becomes usable a few seconds after startup,
	// regardless of the network's full bootstrap (which continues in the
	// background). OnProgress here is therefore just 0 → 100, not
	// incremental.
	node, err := i2pnode.StartI2p(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.OnProgress != nil {
		cfg.OnProgress(100)
	}
	return &i2pTransport{node: node, samBridgeAddr: node.SAMAddr()}, nil
}

func (t *i2pTransport) samAddr() string { return t.samBridgeAddr }

func (t *i2pTransport) trackConn(c net.Conn) {
	t.mu.Lock()
	t.sessions = append(t.sessions, c)
	t.mu.Unlock()
}

// AddHiddenService publishes the I2P destination derived from priv (see
// shared.I2PDestinationPriv) and returns a net.Listener that accepts
// both inbound remote peers (STREAM ACCEPT via SAM, see sam.go) and the
// TUI's local self-connect: samListener is purely virtual (no OS port
// behind it), so the third returned string (localAddr, used by
// cmd/main.go to dial itself directly over TCP) can't be t.samAddr(),
// that's i2pd's SAM control port, it doesn't speak HTTP/WS, and dialing
// it causes an EOF in the handshake. Instead a real local TCP
// net.Listener is created (the same role as bine's svc.LocalListener for
// Tor) and combined with samListener in a fanInListener: both sources
// feed the same server.RunOnListener, so local self-connect and remote
// peers via I2P end up in the same registry/hub. The destination becomes
// the source of DialContext.
func (t *i2pTransport) AddHiddenService(ctx context.Context, key ServiceKey) (net.Listener, string, string, error) {
	ln, addr, localAddr, _, err := t.addHiddenService(ctx, key, true)
	return ln, addr, localAddr, err
}

// AddIsolatedHiddenService publishes the destination like
// AddHiddenService but never makes it the source of DialContext, and
// returns a dialer bound to its own SAM session.
func (t *i2pTransport) AddIsolatedHiddenService(ctx context.Context, key ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	ln, addr, localAddr, sessionID, err := t.addHiddenService(ctx, key, false)
	if err != nil {
		return nil, "", "", nil, err
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return t.dialFrom(ctx, sessionID, addr, false)
	}
	return ln, addr, localAddr, dial, nil
}

// addHiddenService creates the SAM session holding priv's destination
// and its listener. Closing the listener also closes the session's
// control connection, which withdraws the destination from the network,
// and stops using it for dials. asHost makes it the source of
// DialContext.
func (t *i2pTransport) addHiddenService(ctx context.Context, key ServiceKey, asHost bool) (net.Listener, string, string, string, error) {
	if len(key.EncX) == 0 {
		key = DerivedServiceKey(key.Sign)
	}
	priv := key.Sign
	privBlob, err := shared.I2PDestinationPrivKeys(priv, key.EncX)
	if err != nil {
		return nil, "", "", "", err
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(key.EncX)
	if err != nil {
		return nil, "", "", "", err
	}
	addr, err := shared.I2PAddressFromKeys(priv.Public().(ed25519.PublicKey), xPriv.PublicKey().Bytes())
	if err != nil {
		return nil, "", "", "", err
	}
	destB64 := i2pB64Encode(privBlob)
	pub := priv.Public().(ed25519.PublicKey)
	sessionID := fmt.Sprintf("neutrino-host-%x", []byte(pub[:8]))

	conn, err := samSessionCreate(ctx, t.samAddr(), sessionID, destB64)
	if err != nil {
		return nil, "", "", "", err
	}
	t.trackConn(conn)

	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.untrackConn(conn)
		conn.Close()
		return nil, "", "", "", err
	}
	sam := newSAMListener(t.samAddr(), sessionID, samAddr(addr))
	ln := newFanInListener(local, sam)
	ln.onClose = func() {
		t.mu.Lock()
		if t.hostSess == sessionID {
			t.hostSess = ""
		}
		for i, l := range t.listeners {
			if l == ln {
				t.listeners = append(t.listeners[:i], t.listeners[i+1:]...)
				break
			}
		}
		t.mu.Unlock()
		t.untrackConn(conn)
		_ = conn.Close()
	}

	t.mu.Lock()
	if asHost {
		t.hostSess = sessionID
	}
	t.listeners = append(t.listeners, ln)
	t.mu.Unlock()

	return ln, addr, local.Addr().String(), sessionID, nil
}

// untrackConn removes c from the control connections closed by Close().
func (t *i2pTransport) untrackConn(c net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, s := range t.sessions {
		if s == c {
			t.sessions = append(t.sessions[:i], t.sessions[i+1:]...)
			return
		}
	}
}

// DialContext opens a connection to addr (interpreted as "host[:port]",
// the port is ignored: I2P routes by destination, not by port). host can
// be a complete public destination in base64 (the recommended case: the
// caller computes shared.I2PDestinationPub(contact) and encodes it with
// I2PB64Encode) or a .b32.i2p address/hostname, resolved via SAM "NAMING
// LOOKUP" (requires the destination to already be known to the local
// NetDb).
func (t *i2pTransport) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	sessionID, err := t.dialSessionID(ctx)
	if err != nil {
		return nil, err
	}
	return t.dialFrom(ctx, sessionID, addr, true)
}

// dialFrom opens a connection to addr from the sessionID session.
// trackHealth records the outcome for HasCircuits.
func (t *i2pTransport) dialFrom(ctx context.Context, sessionID, addr string, trackHealth bool) (net.Conn, error) {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	dest, err := t.resolveDestination(ctx, host)
	if err != nil {
		return nil, err
	}
	conn, err := samDial(ctx, t.samAddr(), sessionID, dest)
	// Only the outcome of the actual STREAM CONNECT updates the health
	// signal (see HasCircuits), a failure in dialSessionID/
	// resolveDestination above (NAMING LOOKUP, typically specific to the
	// single peer/destination) doesn't imply I2P as a whole is down, so
	// it doesn't touch it.
	if trackHealth {
		t.mu.Lock()
		t.lastDialFailed = err != nil
		t.mu.Unlock()
	}
	return conn, err
}

// dialSessionID returns the session to use for outbound dials: the
// "host" one if already created (AddHiddenService already called),
// otherwise a dedicated client session, created on the fly the first
// time.
func (t *i2pTransport) dialSessionID(ctx context.Context) (string, error) {
	t.mu.Lock()
	if t.hostSess != "" {
		id := t.hostSess
		t.mu.Unlock()
		return id, nil
	}
	if t.cliSess != "" {
		id := t.cliSess
		t.mu.Unlock()
		return id, nil
	}
	t.mu.Unlock()

	const id = "neutrino-cli"
	conn, err := samSessionCreate(ctx, t.samAddr(), id, "TRANSIENT")
	if err != nil {
		return "", err
	}
	t.trackConn(conn)
	t.mu.Lock()
	if t.hostSess == "" && t.cliSess == "" {
		t.cliSess = id
	}
	t.mu.Unlock()
	return id, nil
}

// DialerForToken creates a dedicated SAM session (ephemeral destination)
// for token, giving real isolation (separate I2P tunnels) between chat
// traffic and a file transfer, analogous to Tor's DialerForToken. ctx
// covers only this creation (samSessionCreate, a real blocking SAM
// round-trip, unlike Tor, where building the dialer does no network
// I/O), so the caller's timeout/cancellation is honored here too.
//
// A token already used returns a dialer on the same session: the same
// token is the same isolation domain (a room's invites and its
// connection, a recalled group), and i2pd allows one session per ID.
// Concurrent calls with one token wait for the same SESSION CREATE; a
// failed one is retried by the next call.
func (t *i2pTransport) DialerForToken(ctx context.Context, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	sessionID := "neutrino-tok-" + sanitizeSAMID(token)
	t.mu.Lock()
	if t.tokSess == nil {
		t.tokSess = map[string]*tokenSession{}
	}
	ts, exists := t.tokSess[sessionID]
	if !exists {
		ts = &tokenSession{done: make(chan struct{})}
		t.tokSess[sessionID] = ts
	}
	t.mu.Unlock()
	if exists {
		select {
		case <-ts.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	} else {
		conn, err := samSessionCreate(ctx, t.samAddr(), sessionID, "TRANSIENT")
		if err == nil {
			t.trackConn(conn)
		}
		t.mu.Lock()
		ts.err = err
		if err != nil && t.tokSess[sessionID] == ts {
			delete(t.tokSess, sessionID)
		}
		t.mu.Unlock()
		close(ts.done)
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		dest, err := t.resolveDestination(ctx, host)
		if err != nil {
			return nil, err
		}
		return samDial(ctx, t.samAddr(), sessionID, dest)
	}, nil
}

// resolveDestination returns the base64 blob to pass to STREAM CONNECT:
// if host is already a complete destination it's used directly,
// otherwise it tries a NAMING LOOKUP (for .b32.i2p addresses or
// registered hostnames).
func (t *i2pTransport) resolveDestination(ctx context.Context, host string) (string, error) {
	return resolveSAMDestination(ctx, t.samAddr(), host)
}

// resolveSAMDestination is the free-standing form of
// i2pTransport.resolveDestination, taking samAddr directly instead of
// through a live *i2pTransport, needed by DialerSAM, whose caller (the
// pod, see cmd/pod.go) never builds a full i2pTransport.
func resolveSAMDestination(ctx context.Context, samAddr, host string) (string, error) {
	if looksLikeI2PDestinationBlob(host) {
		return host, nil
	}
	conn, rw, err := samDialRaw(ctx, samAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// The lookup's answer honors ctx too: a bridge that never answers
	// must not hold the dial past its deadline.
	stop := watchCtxDeadline(ctx, conn)
	defer stop()
	fmt.Fprintf(rw, "NAMING LOOKUP NAME=%s\n", host)
	if err := rw.Flush(); err != nil {
		return "", err
	}
	line, err := rw.ReadString('\n')
	if err != nil {
		return "", err
	}
	if !strings.Contains(line, "RESULT=OK") {
		return "", errors.New(i18n.T("transport.err_naming_lookup", host, strings.TrimSpace(line)))
	}
	_, value, ok := strings.Cut(line, "VALUE=")
	if !ok {
		return "", errors.New(i18n.T("transport.err_naming_lookup_no_value", strings.TrimSpace(line)))
	}
	if j := strings.IndexAny(value, " \r\n"); j >= 0 {
		value = value[:j]
	}
	return value, nil
}

// DialerSAM opens a single transient SAM session against samAddr and
// returns a DialContext-shaped function that dials I2P destinations over
// it, reusing the same session for every call, the SAM equivalent of
// tornode.Node.DialContext's single reused Tor dialer. Meant for a
// process that never becomes a full Transport (the pod, see
// cmd/pod.go): the session's control connection is never closed here,
// the OS reclaims it when that process exits.
func DialerSAM(ctx context.Context, samAddr string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	const sessionID = "neutrino-pod"
	if _, err := samSessionCreate(ctx, samAddr, sessionID, "TRANSIENT"); err != nil {
		return nil, err
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		dest, err := resolveSAMDestination(ctx, samAddr, host)
		if err != nil {
			return nil, err
		}
		return samDial(ctx, samAddr, sessionID, dest)
	}, nil
}

// looksLikeI2PDestinationBlob heuristically distinguishes a complete
// public destination (base64 of 391+ bytes, ≥ ~520 characters) from a
// short address (.b32.i2p, ~60 characters, or a hostname). The margin is
// wide, character-level precision isn't needed.
func looksLikeI2PDestinationBlob(s string) bool {
	return len(s) > 200
}

// HasCircuits reports whether I2P currently appears to have working
// connectivity, unlike the Tor equivalent (tornode.go, which actually
// queries "GETINFO circuit-status" on the control port), SAM v3 exposes
// no tunnel status query (only I2PControl, a separate JSON-RPC service
// not integrated here). A session having ever been created
// (hostSess/cliSess non-empty) isn't enough by itself: it also factors
// in the outcome of the last observed dial (lastDialFailed, updated by
// DialContext), a session exists but the most recent dial failed means
// no longer "healthy". This remains a REACTIVE signal, not a proactive
// check like Tor's: if no dial has happened recently, it only reflects
// the last known outcome, not the CURRENT state of the tunnels, an
// intrinsic limit of SAM v3 lacking a direct query, not resolvable
// without I2PControl.
func (t *i2pTransport) HasCircuits() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return (t.hostSess != "" || t.cliSess != "") && !t.lastDialFailed
}

// HSHealthy: SAM gives no state of the destinations' publication, the
// sessions being up is all there is to tell.
func (t *i2pTransport) HSHealthy() bool { return t.HasCircuits() }

// Restart is not available on I2P: the SAM sessions of every
// destination would have to be created again.
func (t *i2pTransport) Restart(ctx context.Context) error {
	return errors.New(i18n.T("transport.err_restart_unsupported"))
}

// ProxyAddr returns i2pd's local SAM bridge "host:port", NOT a SOCKS5
// proxy (see DialerSAM above). Same role as torTransport.ProxyAddr for
// the Transport interface.
func (t *i2pTransport) ProxyAddr() string { return t.samAddr() }

func (t *i2pTransport) LogCh() <-chan string { return t.node.LogCh() }

func (t *i2pTransport) Close() error {
	t.mu.Lock()
	sessions := t.sessions
	t.sessions = nil
	listeners := t.listeners
	t.listeners = nil
	t.tokSess = nil
	t.mu.Unlock()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	for _, c := range sessions {
		_ = c.Close()
	}
	return t.node.Close()
}

// i2pB64Encode encodes to base64 using the alphabet I2P/SAM uses
// ('-' instead of '+', '~' instead of '/', padding not removed).
func i2pB64Encode(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	return strings.NewReplacer("+", "-", "/", "~").Replace(s)
}

func sanitizeSAMID(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteRune('_')
		}
	}
	return sb.String()
}
