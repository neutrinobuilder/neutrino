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
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// sessionRecorder is a fake SAM handler that keeps every session's
// control connection open until the client closes it, and records which
// session each STREAM CONNECT used and which sessions were closed.
type sessionRecorder struct {
	mu        sync.Mutex
	connectBy []string
	closed    map[string]chan struct{}
}

var samIDRe = regexp.MustCompile(`ID=(\S+)`)

func newSessionRecorder() *sessionRecorder {
	return &sessionRecorder{closed: map[string]chan struct{}{}}
}

func (r *sessionRecorder) closedCh(id string) chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch, ok := r.closed[id]
	if !ok {
		ch = make(chan struct{})
		r.closed[id] = ch
	}
	return ch
}

func (r *sessionRecorder) handle(rw *bufio.ReadWriter, cmdLine string) {
	m := samIDRe.FindStringSubmatch(cmdLine)
	if m == nil {
		return
	}
	id := m[1]
	switch {
	case strings.HasPrefix(cmdLine, "SESSION CREATE"):
		rw.WriteString("SESSION STATUS RESULT=OK DESTINATION=abc123\n")
		rw.Flush()
		ch := r.closedCh(id)
		for {
			if _, err := rw.ReadString('\n'); err != nil {
				close(ch)
				return
			}
		}
	case strings.HasPrefix(cmdLine, "STREAM CONNECT"):
		r.mu.Lock()
		r.connectBy = append(r.connectBy, id)
		r.mu.Unlock()
		rw.WriteString("STREAM STATUS RESULT=OK\n")
		rw.Flush()
	case strings.HasPrefix(cmdLine, "STREAM ACCEPT"):
		<-r.closedCh(id)
	}
}

func (r *sessionRecorder) lastConnect() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.connectBy) == 0 {
		return ""
	}
	return r.connectBy[len(r.connectBy)-1]
}

func TestI2PIsolatedServiceDialsFromOwnSession(t *testing.T) {
	rec := newSessionRecorder()
	b := startFakeSAMBridge(t, rec.handle)
	tr := &i2pTransport{samBridgeAddr: b.addr()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostLn, _, _, err := tr.AddHiddenService(ctx, DerivedServiceKey(hostPriv))
	if err != nil {
		t.Fatalf("AddHiddenService: %v", err)
	}
	devLn, _, _, devDial, err := tr.AddIsolatedHiddenService(ctx, DerivedServiceKey(devPriv))
	if err != nil {
		t.Fatalf("AddIsolatedHiddenService: %v", err)
	}
	hostID := fmt.Sprintf("neutrino-host-%x", []byte(hostPriv.Public().(ed25519.PublicKey)[:8]))
	devID := fmt.Sprintf("neutrino-host-%x", []byte(devPriv.Public().(ed25519.PublicKey)[:8]))
	tr.mu.Lock()
	gotHost := tr.hostSess
	tr.mu.Unlock()
	if gotHost != hostID {
		t.Fatalf("hostSess = %q, want %q", gotHost, hostID)
	}

	dest := strings.Repeat("a", 400)
	conn, err := tr.DialContext(ctx, "tcp", dest)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	conn.Close()
	if got := rec.lastConnect(); got != hostID {
		t.Fatalf("DialContext left from %q, want the host session %q", got, hostID)
	}
	conn, err = devDial(ctx, "tcp", dest)
	if err != nil {
		t.Fatalf("isolated dial: %v", err)
	}
	conn.Close()
	if got := rec.lastConnect(); got != devID {
		t.Fatalf("isolated dial left from %q, want %q", got, devID)
	}

	devLn.Close()
	select {
	case <-rec.closedCh(devID):
	case <-time.After(2 * time.Second):
		t.Fatal("closing the isolated listener did not close its SAM session")
	}
	tr.mu.Lock()
	gotHost = tr.hostSess
	tr.mu.Unlock()
	if gotHost != hostID {
		t.Fatalf("hostSess changed to %q after closing the isolated service", gotHost)
	}

	hostLn.Close()
	select {
	case <-rec.closedCh(hostID):
	case <-time.After(2 * time.Second):
		t.Fatal("closing the host listener did not close its SAM session")
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.hostSess != "" {
		t.Fatalf("hostSess = %q after closing its listener, want empty", tr.hostSess)
	}
	if len(tr.sessions) != 0 || len(tr.listeners) != 0 {
		t.Fatalf("closed sessions/listeners still tracked: %d/%d", len(tr.sessions), len(tr.listeners))
	}
}
