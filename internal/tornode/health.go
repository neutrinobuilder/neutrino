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
	"errors"
	"net/textproto"
	"strconv"
	"strings"
	"sync"

	"github.com/cretz/bine/control"
)

// failStreak is how many circuits failing in a row, with none built in
// between, mean that Tor no longer builds new ones (buildsFailing) or no
// longer establishes the introduction points of the onion services
// (servicesUp).
const failStreak = 3

// uploadFailStreak is how many descriptor uploads failing in a row mean
// that the onion services are no longer published: a whole upload round
// (two replicas, four HSDirs each).
const uploadFailStreak = 8

// torHealth follows the circuit and descriptor events of one Tor
// process: whether it still builds new circuits, and whether its onion
// services are published and reachable through their introduction
// points. A circuit that exists says nothing on this: Tor keeps the
// built ones while every new one fails.
type torHealth struct {
	mu          sync.Mutex
	circFails   int             // circuits failed since the last one built, client onion circuits excluded
	introFails  int             // introduction point circuits failed since the last one built
	published   bool            // a descriptor of ours uploaded by this process
	uploadFails int             // uploads of our descriptors failed since the last one succeeded
	services    map[string]bool // service IDs of our onion services
	uploads     map[string]bool // HSDir + service ID → an upload of ours is pending
	waiters     map[*uploadWaiter]bool
	lost        bool // the event connection is closed
	noEvents    bool // the event connection could not be opened: uploads are not followed
}

// uploadWaiter follows the uploads of one service's descriptors from the
// moment it is registered: done gets nil at the first descriptor an
// HSDir stored, an error once every upload attempted has failed or the
// event connection is gone.
type uploadWaiter struct {
	id                string
	attempted, failed int
	done              chan error
}

// waitUpload registers a waiter for the uploads of service id; the
// caller removes it with stopWaiting. Without an event connection the
// waiter is done at once.
func (h *torHealth) waitUpload(id string) *uploadWaiter {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := &uploadWaiter{id: id, done: make(chan error, 1)}
	h.waiters[w] = true
	switch {
	case h.noEvents:
		h.finishLocked(w, nil)
	case h.lost:
		h.finishLocked(w, errLostEvents)
	}
	return w
}

func (h *torHealth) stopWaiting(w *uploadWaiter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.waiters, w)
}

// finishLocked hands w its outcome and unregisters it. The caller holds
// h.mu.
func (h *torHealth) finishLocked(w *uploadWaiter, err error) {
	delete(h.waiters, w)
	w.done <- err
}

// eventsLost ends every waiter: the event connection is closed, no
// upload will be seen any more.
func (h *torHealth) eventsLost() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lost = true
	for w := range h.waiters {
		h.finishLocked(w, errLostEvents)
	}
}

var errLostEvents = errors.New("tor event connection closed")

func newTorHealth() *torHealth {
	return &torHealth{services: map[string]bool{}, uploads: map[string]bool{}, waiters: map[*uploadWaiter]bool{}}
}

// addService records the service ID of one of our onion services,
// before it is added, so its upload events are recognized.
func (h *torHealth) addService(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.services[id] = true
}

// servicePublished records that an onion service was added and its
// descriptor uploaded (tor.Listen waits for it).
func (h *torHealth) servicePublished() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.published, h.uploadFails = true, 0
}

// buildsFailing reports whether new circuits keep failing.
func (h *torHealth) buildsFailing() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.circFails >= failStreak
}

// servicesUp reports whether our onion services are published and their
// introduction points are being established.
func (h *torHealth) servicesUp() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.published && h.uploadFails < uploadFailStreak && h.introFails < failStreak && h.circFails < failStreak
}

// observe updates the state with one event of the process.
func (h *torHealth) observe(e control.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch ev := e.(type) {
	case *control.CircuitEvent:
		h.observeCircuit(ev.Status, ev.Purpose)
	case *control.HSDescEvent:
		h.observeHSDesc(ev.Action, ev.Address, ev.HSDir)
	}
}

// observeCircuit counts the built and failed circuits. A failed client
// circuit to an onion service says that service is unreachable, not
// that Tor cannot build circuits: it is not counted as a failure.
func (h *torHealth) observeCircuit(status, purpose string) {
	switch status {
	case "BUILT":
		h.circFails = 0
		if purpose == "HS_SERVICE_INTRO" {
			h.introFails = 0
		}
	case "FAILED":
		if !strings.HasPrefix(purpose, "HS_CLIENT") {
			h.circFails++
		}
		if purpose == "HS_SERVICE_INTRO" {
			h.introFails++
		}
	}
}

// observeHSDesc follows the uploads of our descriptors. FAILED also
// reports a failed fetch (the self-check fetches our own descriptor): it
// counts only after an UPLOAD to the same HSDir.
func (h *torHealth) observeHSDesc(action, address, hsdir string) {
	if !h.services[address] {
		return
	}
	key := hsdir + " " + address
	switch action {
	case "UPLOAD":
		h.uploads[key] = true
		for w := range h.waiters {
			if w.id == address {
				w.attempted++
			}
		}
	case "UPLOADED":
		delete(h.uploads, key)
		h.published, h.uploadFails = true, 0
		for w := range h.waiters {
			if w.id == address {
				h.finishLocked(w, nil)
			}
		}
	case "FAILED":
		if h.uploads[key] {
			delete(h.uploads, key)
			h.uploadFails++
			for w := range h.waiters {
				if w.id == address {
					w.failed++
					if w.failed >= w.attempted {
						h.finishLocked(w, errors.New("all descriptor uploads failed"))
					}
				}
			}
		}
	}
}

// watchEvents opens a second control connection to the process on port,
// used only for circuit and descriptor events, and feeds them to h. A
// connection of its own: the process's controller is never left waiting
// for an event while a request waits for its reply. stop closes it.
func watchEvents(port int, h *torHealth) (stop func(), err error) {
	tc, err := textproto.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	conn := control.NewConn(tc)
	if err := conn.Authenticate(""); err != nil {
		conn.Close()
		return nil, err
	}
	ch := make(chan control.Event, 64)
	if err := conn.AddEventListener(ch, control.EventCodeCircuit, control.EventCodeHSDesc); err != nil {
		conn.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for conn.HandleNextEvent() == nil {
		}
	}()
	// Drained until the reading loop ends: bine sends each event on ch
	// blocking, holding the connection's read lock.
	go func() {
		for {
			select {
			case e := <-ch:
				h.observe(e)
			case <-done:
				h.eventsLost()
				return
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { conn.Close() }) }, nil
}
