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

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"neutrino/internal/keystore"
	"neutrino/internal/transport"
)

// deleteTestFile creates a file with alice, her decoy and bob in a
// directory of its own.
func deleteTestFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfg", "keystore")
	alice, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := keystore.New("alice-decoy")
	if err != nil {
		t.Fatal(err)
	}
	u, err := keystore.CreateFile(path, "pf", "alice-pw", "duress-pw", "net-pw", alice, decoy, nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.AddRealIdentity("bob-pw", "net-pw", bob); err != nil {
		t.Fatal(err)
	}
	if err := u.SaveSlot(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func opens(path, pw string) bool {
	_, ok, _ := keystore.LoadAndUnlock(path, "pf", pw)
	return ok
}

// TestDeleteLocalIdentityOrder: the network closes while the identity
// still opens, then its slot is overwritten, then, for the file's last
// identity and the decoy, the file is wiped; no save of the session
// writes the file again.
func TestDeleteLocalIdentityOrder(t *testing.T) {
	run := func(t *testing.T, path, pw string) (*keystore.UnlockedSlot, bool) {
		t.Helper()
		u, ok, err := keystore.LoadAndUnlock(path, "pf", pw)
		if err != nil || !ok {
			t.Fatalf("unlock %s: %v", pw, err)
		}
		var closedFirst, called bool
		disconnect := func() {
			if !called {
				closedFirst = opens(path, pw)
			}
			called = true
		}
		if err := deleteLocalIdentity(context.Background(), u, nil, "", transport.KindTor, time.Minute, path, disconnect); err != nil {
			t.Fatalf("deleteLocalIdentity: %v", err)
		}
		if !called || !closedFirst {
			t.Fatalf("the network was not closed before the overwrite (called %v)", called)
		}
		return u, ok
	}

	t.Run("not the last identity", func(t *testing.T) {
		path := deleteTestFile(t)
		u, _ := run(t, path, "bob-pw")
		if opens(path, "bob-pw") || !opens(path, "alice-pw") || !opens(path, "duress-pw") {
			t.Fatal("only bob's slot must be overwritten")
		}
		if err := u.SaveSlot(path); err == nil || opens(path, "bob-pw") {
			t.Fatal("a save after the deletion wrote bob again")
		}
	})

	t.Run("last identity", func(t *testing.T) {
		path := deleteTestFile(t)
		bob, _, _ := keystore.LoadAndUnlock(path, "pf", "bob-pw")
		if err := bob.DeleteOwnSlot(path); err != nil {
			t.Fatal(err)
		}
		u, _ := run(t, path, "alice-pw")
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("the file is still there: %v", err)
		}
		if err := u.SaveSlot(path); err == nil {
			t.Fatal("a save after the deletion must be refused")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("a save after the deletion wrote the file again")
		}
	})

	t.Run("decoy", func(t *testing.T) {
		path := deleteTestFile(t)
		u, _ := run(t, path, "duress-pw")
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("the file is still there: %v", err)
		}
		if err := u.SaveSlot(path); err == nil {
			t.Fatal("a save after the deletion must be refused")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("a save after the deletion wrote the file again")
		}
	})
}
