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
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"neutrino/internal/config"
	"neutrino/internal/indoor"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// pipeSync replaces the LAN window of the indoor sync with one session
// over an in-memory pipe between the two callers.
func pipeSync(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	var waiting net.Conn
	runSync = func(_ context.Context, root *keymodel.RootKey, my indoor.SyncPayload, round indoor.TombstoneRound, gate indoor.Gate, _ func(indoor.Event)) (indoor.SyncPayload, bool, error) {
		mu.Lock()
		conn, initiator := waiting, false
		if conn == nil {
			var other net.Conn
			conn, other = net.Pipe()
			waiting, initiator = other, true
		} else {
			waiting = nil
		}
		mu.Unlock()
		defer conn.Close()
		return indoor.RunSession(conn, 5*time.Second, root, my, initiator, round, gate)
	}
	t.Cleanup(func() { runSync = indoor.RunSync })
}

// restoredSibling restores a's identity on a new file from a's backup
// with its invitation, as "neutrino restore" with a's network password.
func restoredSibling(t *testing.T, a *testNode) (string, *keystore.UnlockedSlot) {
	t.Helper()
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	invite, err := a.u.NewInvite(testNetPassword)
	if err != nil {
		t.Fatal(err)
	}
	data, err := a.u.ExportBackupFile(&invite)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.ImportFromBackupFile(words, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.OpenBackupInvite(testNetPassword); err != nil {
		t.Fatal(err)
	}
	ks.SetDeviceLabel("B")
	duress, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "keystore")
	u, err := keystore.CreateFile(path, "pf", "real-secret", "duress-secret", testNetPassword, ks, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	return path, u
}

// indoorBoth runs RunIndoorSync on a and b at once.
func indoorBoth(t *testing.T, ua *keystore.UnlockedSlot, pa string, pra IndoorPrompts, ub *keystore.UnlockedSlot, pb string, prb IndoorPrompts) (IndoorOutcome, error, IndoorOutcome, error) {
	t.Helper()
	var oa, ob IndoorOutcome
	var ea, eb error
	var wg sync.WaitGroup
	wg.Go(func() { oa, ea = RunIndoorSync(t.Context(), ua, pa, config.Default(), testNetPassword, pra) })
	wg.Go(func() { ob, eb = RunIndoorSync(t.Context(), ub, pb, config.Default(), testNetPassword, prb) })
	wg.Wait()
	return oa, ea, ob, eb
}

// TestIndoorSyncConfirmsWithCode: B, restored from A's backup, meets A
// in an indoor sync. Before the code nothing of A's reaches B: no
// contact. B shows the code, A asks it; a wrong code is asked again, the
// right one confirms B on A in the network and in the identity, and B
// holds itself valid at once. A second sync then exchanges everything.
func TestIndoorSyncConfirmsWithCode(t *testing.T) {
	pipeSync(t)
	a := newTestNetwork(t, 1)[0]
	pathB, ub := restoredSibling(t, a)
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	addSyncTestContact(t, a.u, a.path, "bob", bob.IdentityPubKey(), time.Time{})
	bd, _ := ub.Devices()

	shown := make(chan string, 1)
	var code string
	var asked []string
	codeA := IndoorPrompts{AskCode: func(label string, wrong bool) (string, error) {
		asked = append(asked, label)
		if !wrong {
			code = <-shown
			return "AAAAAAAA", nil
		}
		return code, nil
	}}
	codeB := IndoorPrompts{ShowCode: func(c string) { shown <- c }}
	oa, ea, ob, eb := indoorBoth(t, a.u, a.path, codeA, ub, pathB, codeB)
	if ea != nil || eb != nil {
		t.Fatalf("errors: A %v, B %v", ea, eb)
	}
	if oa.Result != IndoorConfirmedPeer || oa.Label != "B" || ob.Result != IndoorConfirmedHere {
		t.Fatalf("outcomes: A %+v, B %+v", oa, ob)
	}
	if len(asked) != 2 {
		t.Fatalf("code asked %d times, want 2 (wrong, then right)", len(asked))
	}
	if n := len(ub.Identity.LiveContacts()); n != 0 {
		t.Fatalf("B got %d contacts before being valid", n)
	}
	if st := a.u.SiblingStates()[string(bd.DeviceID)]; st != keystore.SiblingValid {
		t.Fatalf("B on A's network: %v", st)
	}
	if st, ok := a.u.Identity.SiblingIdentityState(bd.DeviceID); !ok || st != keymodel.Valid {
		t.Fatalf("B in A's identity: %v %v", st, ok)
	}

	// The confirmation hands B the network and A's record: B holds
	// itself valid at once, and a second sync exchanges everything.
	if !ub.IndoorSelfValid() {
		t.Fatal("B does not see itself valid after A's confirmation")
	}
	oa, ea, ob, eb = indoorBoth(t, a.u, a.path, IndoorPrompts{}, ub, pathB, IndoorPrompts{})
	if ea != nil || eb != nil || oa.Result != IndoorSynced || ob.Result != IndoorSynced {
		t.Fatalf("second sync: A %+v %v, B %+v %v", oa, ea, ob, eb)
	}
	if n := len(ub.Identity.LiveContacts()); n != 1 {
		t.Fatalf("B has %d contacts after the full sync, want 1", n)
	}
}

// TestIndoorSyncCodeCancelled: a code not typed confirms nothing on
// either side and passes nothing.
func TestIndoorSyncCodeCancelled(t *testing.T) {
	pipeSync(t)
	a := newTestNetwork(t, 1)[0]
	pathB, ub := restoredSibling(t, a)
	bd, _ := ub.Devices()
	codeA := IndoorPrompts{AskCode: func(string, bool) (string, error) { return "", errors.New("cancelled") }}
	codeB := IndoorPrompts{ShowCode: func(string) {}}
	oa, ea, ob, eb := indoorBoth(t, a.u, a.path, codeA, ub, pathB, codeB)
	if ea != nil || eb != nil || oa.Result != IndoorNotConfirmed || ob.Result != IndoorNotConfirmed {
		t.Fatalf("A %+v %v, B %+v %v", oa, ea, ob, eb)
	}
	if st, ok := a.u.Identity.SiblingIdentityState(bd.DeviceID); ok && st == keymodel.Valid {
		t.Fatal("B valid in A's identity without the code")
	}
	d, _ := a.u.Devices()
	for _, id := range d.CodeConfirmed {
		if bytes.Equal(id, bd.DeviceID) {
			t.Fatal("B recorded as confirmed with its code")
		}
	}
}

// TestIndoorSyncBothToConfirm: two devices restored from the same
// backup, neither valid, confirm nothing and say so.
func TestIndoorSyncBothToConfirm(t *testing.T) {
	pipeSync(t)
	a := newTestNetwork(t, 1)[0]
	pathB, ub := restoredSibling(t, a)
	pathC, uc := restoredSibling(t, a)
	_, eb, _, ec := indoorBoth(t, ub, pathB, IndoorPrompts{}, uc, pathC, IndoorPrompts{})
	if !errors.Is(eb, ErrIndoorBothToConfirm) || !errors.Is(ec, ErrIndoorBothToConfirm) {
		t.Fatalf("B %v, C %v", eb, ec)
	}
}

// TestIndoorSyncConfirmsWordsOnly: B, restored from A's 24 words only,
// founds a network of its own at birth: A confirms it with its code in
// the identity only, the two networks stay apart (A has no sibling, B
// stays the founder of its own), and both report the other network. A
// second sync between the two, both valid in the identity, exchanges
// nothing and says the two devices are in different networks.
func TestIndoorSyncConfirmsWordsOnly(t *testing.T) {
	pipeSync(t)
	a := newTestNetwork(t, 1)[0]
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	ks.SetDeviceLabel("B")
	duress, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	pathB := filepath.Join(t.TempDir(), "keystore")
	ub, err := keystore.CreateFile(pathB, "pf", "real-secret", "duress-secret", testNetPassword, ks, duress, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Neither holds the other valid: each confirms the other with the
	// code shown on its screen.
	toA, toB := make(chan string, 1), make(chan string, 1)
	codeA := IndoorPrompts{ShowCode: func(c string) { toB <- c }, AskCode: func(string, bool) (string, error) { return <-toA, nil }}
	codeB := IndoorPrompts{ShowCode: func(c string) { toA <- c }, AskCode: func(string, bool) (string, error) { return <-toB, nil }}
	oa, ea, ob, eb := indoorBoth(t, a.u, a.path, codeA, ub, pathB, codeB)
	if ea != nil || eb != nil || oa.Result != IndoorConfirmedPeer || ob.Result != IndoorConfirmedPeer || !oa.OtherNetwork || !ob.OtherNetwork {
		t.Fatalf("A %+v %v, B %+v %v", oa, ea, ob, eb)
	}
	ad, _ := a.u.Devices()
	bd, _ := ub.Devices()
	if len(ad.Siblings) != 0 || len(bd.Siblings) != 0 {
		t.Fatalf("networks merged: A %d siblings, B %d", len(ad.Siblings), len(bd.Siblings))
	}
	if len(bd.NetOrder) != 1 || !bytes.Equal(bd.NetOrder[0], bd.DeviceID) || !ub.IndoorSelfValid() {
		t.Fatalf("B is not the valid founder of its own network: order %x", bd.NetOrder)
	}
	if st, ok := a.u.Identity.SiblingIdentityState(bd.DeviceID); !ok || st != keymodel.Valid {
		t.Fatalf("B in A's identity: %v %v", st, ok)
	}
	if st, ok := ub.Identity.SiblingIdentityState(ad.DeviceID); !ok || st != keymodel.Valid {
		t.Fatalf("A in B's identity: %v %v", st, ok)
	}
	oa, ea, ob, eb = indoorBoth(t, a.u, a.path, IndoorPrompts{}, ub, pathB, IndoorPrompts{})
	if ea != nil || eb != nil || oa.Result != IndoorOtherNetwork || ob.Result != IndoorOtherNetwork || oa.Label != "B" || ob.Label != "A" {
		t.Fatalf("second sync: A %+v %v, B %+v %v", oa, ea, ob, eb)
	}
}

// TestRestoredFileFoundsNetwork: a file restored outside any network (24
// words only, or "no other device of this identity") founds a network of
// its own at birth and is valid in it; the backup with its invitation
// brings the file into the origin's network instead.
func TestRestoredFileFoundsNetwork(t *testing.T) {
	a := newTestNetwork(t, 1)[0]
	words, err := a.u.Identity.Mnemonic()
	if err != nil {
		t.Fatal(err)
	}
	create := func(ks *keystore.Keystore) *keystore.UnlockedSlot {
		duress, err := keystore.New("alice-decoy")
		if err != nil {
			t.Fatal(err)
		}
		u, err := keystore.CreateFile(filepath.Join(t.TempDir(), "keystore"), "pf", "real-secret", "duress-secret", testNetPassword, ks, duress, nil)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	founder := func(what string, u *keystore.UnlockedSlot) {
		t.Helper()
		d, _ := u.Devices()
		if len(d.Siblings) != 0 || len(d.NetOrder) != 1 || !bytes.Equal(d.NetOrder[0], d.DeviceID) {
			t.Fatalf("%s: order %x, %d siblings", what, d.NetOrder, len(d.Siblings))
		}
		if !u.NetworkSelfValid() {
			t.Fatalf("%s: not valid in its own network", what)
		}
	}
	wordsOnly, err := keystore.ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	founder("words only", create(wordsOnly))
	allLost, err := keystore.ImportFromMnemonic(words, "alice")
	if err != nil {
		t.Fatal(err)
	}
	allLost.RestoredAllLost()
	founder("all lost", create(allLost))
	_, u := restoredSibling(t, a)
	ad, _ := a.u.Devices()
	if d, _ := u.Devices(); len(d.NetOrder) == 0 || !bytes.Equal(d.NetOrder[0], ad.DeviceID) {
		t.Fatalf("a file restored with the invitation is not in the origin's network: order %x", d.NetOrder)
	}
}
