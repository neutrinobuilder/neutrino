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

//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

// sessionOf is the session ID of the calling process, read from
// /proc/self/stat (the field after the parenthesized command name:
// state, ppid, pgrp, session).
func sessionOf() int {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return -1
	}
	s := string(b)
	var state string
	var ppid, pgrp, sid int
	if _, err := fmt.Sscanf(s[strings.LastIndexByte(s, ')')+2:], "%s %d %d %d", &state, &ppid, &pgrp, &sid); err != nil {
		return -1
	}
	return sid
}

// writeSessionInfo writes "pid sid" of the helper process to path.
func writeSessionInfo(path string) {
	_ = os.WriteFile(path, []byte(fmt.Sprintf("%d %d", os.Getpid(), sessionOf())), 0600)
}

// TestSpawnPodOwnSession: the pod leads a session of its own, not the
// parent's, so a hangup of the parent's terminal never reaches it.
func TestSpawnPodOwnSession(t *testing.T) {
	out := t.TempDir() + "/session"
	if err := spawnPod(os.Args[0], nil, []string{"GO_WANT_POD_HELPER=1", "POD_HELPER_SESSION=" + out}, keystore.PodSnapshot{}); err != nil {
		t.Fatalf("spawnPod: %v", err)
	}
	var pid, sid int
	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, err := os.ReadFile(out); err == nil {
			if n, _ := fmt.Sscanf(string(b), "%d %d", &pid, &sid); n == 2 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("helper process never reported its session")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mySid := sessionOf()
	if sid != pid || sid == mySid {
		t.Errorf("pod pid %d in session %d (parent session %d): want a session of its own", pid, sid, mySid)
	}
}
