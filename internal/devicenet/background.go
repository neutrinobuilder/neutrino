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
	"context"
	"net"
	"sync"
)

// DialFunc dials a sibling's device hidden service.
type DialFunc = func(context.Context, string, string) (net.Conn, error)

// PublishInBackground runs publish (the device hidden service
// publication) in a goroutine and returns at once a listener and a dialer
// that stand in for the ones publish returns: Accept and Dial wait for
// the publication, then use its result. Siblings derive the device
// address from its key and retry at every heartbeat, so a service not yet
// published only looks offline to them. onErr gets a publication error
// unless ctx ended or the listener was closed first.
func PublishInBackground(ctx context.Context, publish func(context.Context) (net.Listener, DialFunc, error), onErr func(error)) (net.Listener, DialFunc) {
	ctx, cancel := context.WithCancel(ctx)
	s := &backgroundService{ready: make(chan struct{}), closed: make(chan struct{}), cancel: cancel}
	go func() {
		ln, dial, err := publish(ctx)
		s.mu.Lock()
		closed := s.isClosed
		if err == nil && closed {
			_ = ln.Close()
			ln, dial, err = nil, nil, net.ErrClosed
		}
		s.ln, s.dial, s.err = ln, dial, err
		s.mu.Unlock()
		close(s.ready)
		if err != nil && !closed && ctx.Err() == nil && onErr != nil {
			onErr(err)
		}
	}()
	return s, s.dialContext
}

type backgroundService struct {
	ready    chan struct{}
	closed   chan struct{}
	cancel   context.CancelFunc
	mu       sync.Mutex
	isClosed bool
	ln       net.Listener
	dial     DialFunc
	err      error
}

func (s *backgroundService) wait(ctx context.Context) error {
	select {
	case <-s.ready:
	case <-s.closed:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed {
		return net.ErrClosed
	}
	return s.err
}

func (s *backgroundService) Accept() (net.Conn, error) {
	if err := s.wait(context.Background()); err != nil {
		return nil, err
	}
	return s.ln.Accept()
}

func (s *backgroundService) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := s.wait(ctx); err != nil {
		return nil, err
	}
	return s.dial(ctx, network, addr)
}

// Close stops a publication still running and closes the published
// listener.
func (s *backgroundService) Close() error {
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return nil
	}
	s.isClosed = true
	ln := s.ln
	s.mu.Unlock()
	close(s.closed)
	s.cancel()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *backgroundService) Addr() net.Addr { return backgroundAddr{} }

type backgroundAddr struct{}

func (backgroundAddr) Network() string { return "tcp" }
func (backgroundAddr) String() string  { return "device-service" }
