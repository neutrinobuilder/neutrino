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
	"errors"
	"net"
	"testing"
	"time"
)

func localListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// Accept and Dial wait for the publication, then use its listener and
// dialer.
func TestPublishInBackgroundWaitsForPublication(t *testing.T) {
	real := localListener(t)
	release := make(chan struct{})
	var d net.Dialer
	ln, dial := PublishInBackground(context.Background(), func(context.Context) (net.Listener, DialFunc, error) {
		<-release
		return real, d.DialContext, nil
	}, nil)
	defer ln.Close()

	accepted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		accepted <- err
	}()
	select {
	case err := <-accepted:
		t.Fatalf("Accept returned before the publication: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	c, err := dial(context.Background(), "tcp", real.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
}

// Closing before the publication ends cancels it and closes the
// listener it returns anyway.
func TestPublishInBackgroundCloseBeforePublication(t *testing.T) {
	real := localListener(t)
	started := make(chan struct{})
	ln, dial := PublishInBackground(context.Background(), func(ctx context.Context) (net.Listener, DialFunc, error) {
		close(started)
		<-ctx.Done()
		return real, nil, nil
	}, func(err error) { t.Errorf("onErr called after Close: %v", err) })
	<-started
	ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "x:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Dial after Close: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := real.Accept(); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("published listener left open")
		}
	}
}

// A failed publication is reported once; Accept and Dial return its
// error.
func TestPublishInBackgroundError(t *testing.T) {
	fail := errors.New("no intro circuits")
	reported := make(chan error, 1)
	ln, dial := PublishInBackground(context.Background(), func(context.Context) (net.Listener, DialFunc, error) {
		return nil, nil, fail
	}, func(err error) { reported <- err })
	defer ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, fail) {
		t.Fatalf("Accept: %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "x:80"); !errors.Is(err, fail) {
		t.Fatalf("Dial: %v", err)
	}
	if err := <-reported; !errors.Is(err, fail) {
		t.Fatalf("onErr: %v", err)
	}
}
