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

//go:build neutrino_agent

package transport

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// publishedDir, when set, receives one empty file per address this
// process currently publishes, on any network, removed when the service
// is withdrawn: end-to-end tests read it to see what is published.
var publishedDir string

// RecordPublished makes every transport started from now on record its
// published addresses under dir/published.
func RecordPublished(dir string) {
	publishedDir = filepath.Join(dir, "published")
}

func init() {
	wrapStarted = func(t Transport) Transport {
		if publishedDir == "" {
			return t
		}
		if err := os.MkdirAll(publishedDir, 0o700); err != nil {
			return t
		}
		return &recordingTransport{Transport: t, dir: publishedDir}
	}
}

type recordingTransport struct {
	Transport
	dir string

	mu    sync.Mutex
	files map[string]bool
}

func (t *recordingTransport) record(ln net.Listener, addr string) net.Listener {
	if addr == "" || addr != filepath.Base(addr) || strings.HasPrefix(addr, ".") {
		return ln
	}
	path := filepath.Join(t.dir, addr)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return ln
	}
	t.mu.Lock()
	if t.files == nil {
		t.files = map[string]bool{}
	}
	t.files[path] = true
	t.mu.Unlock()
	return &recordingListener{Listener: ln, t: t, path: path}
}

// forget removes the address file at path.
func (t *recordingTransport) forget(path string) {
	t.mu.Lock()
	delete(t.files, path)
	t.mu.Unlock()
	_ = os.Remove(path)
}

// Close withdraws every address still recorded, as closing the
// transport withdraws its services.
func (t *recordingTransport) Close() error {
	t.mu.Lock()
	files := t.files
	t.files = nil
	t.mu.Unlock()
	for path := range files {
		_ = os.Remove(path)
	}
	return t.Transport.Close()
}

func (t *recordingTransport) AddHiddenService(ctx context.Context, key ServiceKey) (net.Listener, string, string, error) {
	ln, addr, localAddr, err := t.Transport.AddHiddenService(ctx, key)
	if err != nil {
		return ln, addr, localAddr, err
	}
	return t.record(ln, addr), addr, localAddr, nil
}

func (t *recordingTransport) AddIsolatedHiddenService(ctx context.Context, key ServiceKey) (net.Listener, string, string, func(context.Context, string, string) (net.Conn, error), error) {
	ln, addr, localAddr, dial, err := t.Transport.AddIsolatedHiddenService(ctx, key)
	if err != nil {
		return ln, addr, localAddr, dial, err
	}
	return t.record(ln, addr), addr, localAddr, dial, nil
}

// recordingListener removes its address file when the service is
// withdrawn.
type recordingListener struct {
	net.Listener
	t    *recordingTransport
	path string
	once sync.Once
}

func (l *recordingListener) Close() error {
	l.once.Do(func() { l.t.forget(l.path) })
	return l.Listener.Close()
}
