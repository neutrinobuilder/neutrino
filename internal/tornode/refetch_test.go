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

package tornode

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// refetchNode returns a Node whose HSFETCH and rendezvous closes are
// recorded: fetched returns the HSFETCH addresses, closes the
// "onion/socksUser" pairs of the closes.
func refetchNode() (n *Node, fetched func() []string, closes func() []string) {
	var mu sync.Mutex
	var got, closed []string
	done := make(chan struct{}, 32)
	n = &Node{
		fetchDesc: func(a string) error {
			mu.Lock()
			got = append(got, a)
			mu.Unlock()
			done <- struct{}{}
			return nil
		},
		closeRend: func(onion, user string) ([]string, error) {
			mu.Lock()
			closed = append(closed, onion+"/"+user)
			mu.Unlock()
			done <- struct{}{}
			return nil, nil
		},
	}
	wait := func() {
		// refetchAfterDialFailure fetches in a goroutine.
		timeout := time.After(100 * time.Millisecond)
		for {
			select {
			case <-done:
				continue
			case <-timeout:
			}
			break
		}
	}
	fetched = func() []string {
		wait()
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
	closes = func() []string {
		wait()
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), closed...)
	}
	return n, fetched, closes
}

const testOnion = "lhfip2pylspqrog7aptozkyrshamcfimhbxspgtubrecng5ejxy7o4id"

// A failed dial to an onion address asks for its descriptor once per
// interval; other addresses and cancelled dials are ignored.
func TestRefetchAfterDialFailure(t *testing.T) {
	n, fetched, closes := refetchNode()
	fail := errors.New("general SOCKS server failure")
	n.refetchAfterDialFailure(testOnion+".onion:80", "", fail)
	n.refetchAfterDialFailure(testOnion+".onion:80", "", context.DeadlineExceeded)
	n.refetchAfterDialFailure("example.com:443", "", fail)
	n.refetchAfterDialFailure("other2pylspqrog7aptozkyrshamcfimhbxspgtubrecng5ejxy7o4id.onion:80", "", context.Canceled)
	got := fetched()
	if len(got) != 1 || got[0] != testOnion {
		t.Fatalf("fetched %v, want [%s]", got, testOnion)
	}
	if c := closes(); len(c) != 1 || c[0] != testOnion+"/" {
		t.Fatalf("closed %v, want [%s/]", c, testOnion)
	}
}

// Once the interval has passed the same address is fetched again.
func TestRefetchAfterDialFailureInterval(t *testing.T) {
	n, fetched, closes := refetchNode()
	n.refetchAfterDialFailure(testOnion+".onion:80", "", errors.New("x"))
	n.refetchMu.Lock()
	n.refetchAt[testOnion] = time.Now().Add(-hsRefetchInterval)
	n.closeAt[testOnion+"\x00"] = time.Now().Add(-hsRefetchInterval)
	n.refetchMu.Unlock()
	n.refetchAfterDialFailure(testOnion+".onion:80", "", errors.New("x"))
	if got := fetched(); len(got) != 2 {
		t.Fatalf("fetched %v, want two requests", got)
	}
	if c := closes(); len(c) != 2 {
		t.Fatalf("closed %v, want two closes", c)
	}
}

// The rendezvous close is bounded per address and SOCKS username: a
// failure through another isolated dialer closes its own circuits
// within the interval, while the descriptor is fetched once.
func TestRefetchAfterDialFailurePerSocksUser(t *testing.T) {
	n, fetched, closes := refetchNode()
	n.refetchAfterDialFailure(testOnion+".onion:80", "room-a", errors.New("x"))
	n.refetchAfterDialFailure(testOnion+".onion:80", "room-a", errors.New("x"))
	n.refetchAfterDialFailure(testOnion+".onion:80", "room-b", errors.New("x"))
	if got := fetched(); len(got) != 1 {
		t.Fatalf("fetched %v, want one request", got)
	}
	// The closes run in goroutines, in no fixed order.
	c := closes()
	slices.Sort(c)
	if len(c) != 2 || c[0] != testOnion+"/room-a" || c[1] != testOnion+"/room-b" {
		t.Fatalf("closed %v, want room-a and room-b", c)
	}
}

// joinedRendCircuits picks only the joined client rendezvous circuits to
// the address opened with the given SOCKS username.
func TestJoinedRendCircuits(t *testing.T) {
	other := "other2pylspqrog7aptozkyrshamcfimhbxspgtubrecng5ejxy7o4id"
	status := "" +
		"85 BUILT $A~a,$B~b,$C~c PURPOSE=HS_CLIENT_REND HS_STATE=HSCR_JOINED REND_QUERY=" + testOnion + " TIME_CREATED=2026-11-14T17:47:15.000000\n" +
		"86 BUILT $A~a,$D~d PURPOSE=HS_CLIENT_INTRO HS_STATE=HSCI_DONE REND_QUERY=" + testOnion + " TIME_CREATED=2026-11-14T17:47:15.000000\n" +
		"87 BUILT $A~a,$E~e PURPOSE=HS_CLIENT_REND HS_STATE=HSCR_JOINED REND_QUERY=" + testOnion + " TIME_CREATED=2026-11-14T17:47:16.000000 SOCKS_USERNAME=\"room a\" SOCKS_PASSWORD=\"room a\"\n" +
		"88 BUILT $A~a,$F~f PURPOSE=HS_CLIENT_REND HS_STATE=HSCR_READY REND_QUERY=" + testOnion + " TIME_CREATED=2026-11-14T17:47:17.000000\n" +
		"89 BUILT $A~a,$G~g PURPOSE=HS_CLIENT_REND HS_STATE=HSCR_JOINED REND_QUERY=" + other + " TIME_CREATED=2026-11-14T17:47:18.000000\n" +
		"90 BUILT $A~a,$H~h PURPOSE=GENERAL TIME_CREATED=2026-11-14T17:47:19.000000\n"
	if got := joinedRendCircuits(status, testOnion, ""); len(got) != 1 || got[0] != "85" {
		t.Fatalf("shared dialer: got %v, want [85]", got)
	}
	if got := joinedRendCircuits(status, testOnion, "room a"); len(got) != 1 || got[0] != "87" {
		t.Fatalf("isolated dialer: got %v, want [87]", got)
	}
	if got := joinedRendCircuits(status, testOnion, "room b"); len(got) != 0 {
		t.Fatalf("unknown username: got %v, want none", got)
	}
}
