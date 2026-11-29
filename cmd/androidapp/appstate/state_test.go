package appstate

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"neutrino/androidapp/chat"
	"neutrino/internal/config"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// --- Contact state (online / seenByPeer / streak) ---------------------------

func TestContactStatusUnknownContactIsAllZeroValues(t *testing.T) {
	s := &State{}
	online, knownOnline, seenByPeer, seenByPeerAt := s.ContactStatus([]byte("nobody"))
	if online || knownOnline {
		t.Fatalf("ContactStatus on a contact never probed: online=%v knownOnline=%v, want both false", online, knownOnline)
	}
	if seenByPeer != nil {
		t.Fatalf("seenByPeer = %v, want nil (never probed)", *seenByPeer)
	}
	if !seenByPeerAt.IsZero() {
		t.Fatalf("seenByPeerAt = %v, want zero value", seenByPeerAt)
	}
}

func TestSetContactOnlineTracksLastResultNotOR(t *testing.T) {
	s := &State{}
	s.SetContactOnline([]byte("bob"), true)
	online, knownOnline, _, _ := s.ContactStatus([]byte("bob"))
	if !online || !knownOnline {
		t.Fatalf("after SetContactOnline(true): online=%v knownOnline=%v, want both true", online, knownOnline)
	}
	s.SetContactOnline([]byte("bob"), false)
	online, knownOnline, _, _ = s.ContactStatus([]byte("bob"))
	if online || !knownOnline {
		t.Fatalf("after SetContactOnline(false): online=%v knownOnline=%v, want (false,true)", online, knownOnline)
	}
}

func TestSetContactSeenByPeerIsTrueAndTimestamped(t *testing.T) {
	s := &State{}
	before := time.Now()
	s.SetContactSeenByPeer([]byte("alice"))
	after := time.Now()

	_, _, seenByPeer, seenByPeerAt := s.ContactStatus([]byte("alice"))
	if seenByPeer == nil || !*seenByPeer {
		t.Fatalf("seenByPeer = %v, want true", seenByPeer)
	}
	if seenByPeerAt.Before(before) || seenByPeerAt.After(after) {
		t.Fatalf("seenByPeerAt = %v, want between %v and %v", seenByPeerAt, before, after)
	}
}

func TestSeenByPeerNeverResetsToNilOnceTrue(t *testing.T) {
	s := &State{}
	s.SetContactSeenByPeer([]byte("alice"))
	// Many offline cycles must never turn seenByPeer back to nil or false:
	// a "true" confirmation never decays on its own (see the comment on
	// the contactSeenByPeer field).
	for range 10 {
		s.SetContactOnline([]byte("alice"), false)
	}
	_, _, seenByPeer, _ := s.ContactStatus([]byte("alice"))
	if seenByPeer == nil || !*seenByPeer {
		t.Fatalf("seenByPeer after offline cycles = %v, want still true (no automatic decay)", seenByPeer)
	}
}

func TestSeenByPeerNeverFlipsFalseWhileOffline(t *testing.T) {
	s := &State{}
	// Many OFFLINE cycles must never flip to false: "I can't reach them"
	// proves nothing about the reverse direction.
	for range 20 {
		s.SetContactOnline([]byte("carol"), false)
	}
	_, _, seenByPeer, _ := s.ContactStatus([]byte("carol"))
	if seenByPeer != nil {
		t.Fatalf("seenByPeer after offline cycles only = %v, want nil (never a diagnosis while offline)", *seenByPeer)
	}
}

func TestSeenByPeerFlipsFalseOnlyAfterConsecutiveOnlineStreak(t *testing.T) {
	s := &State{}
	s.Config.ProbeRetryCount = 3

	s.SetContactOnline([]byte("dave"), true)
	if _, _, seenByPeer, _ := s.ContactStatus([]byte("dave")); seenByPeer != nil {
		t.Fatalf("after 1 online cycle: seenByPeer = %v, want still nil (threshold 3)", *seenByPeer)
	}
	s.SetContactOnline([]byte("dave"), true)
	if _, _, seenByPeer, _ := s.ContactStatus([]byte("dave")); seenByPeer != nil {
		t.Fatalf("after 2 online cycles: seenByPeer = %v, want still nil (threshold 3)", *seenByPeer)
	}
	s.SetContactOnline([]byte("dave"), true)
	_, _, seenByPeer, _ := s.ContactStatus([]byte("dave"))
	if seenByPeer == nil || *seenByPeer {
		t.Fatalf("after 3 consecutive online cycles without confirmation: seenByPeer = %v, want false", seenByPeer)
	}
}

func TestOnlineStreakResetsOnAnyOfflineCycle(t *testing.T) {
	s := &State{}
	s.Config.ProbeRetryCount = 3

	s.SetContactOnline([]byte("erin"), true)
	s.SetContactOnline([]byte("erin"), true)
	s.SetContactOnline([]byte("erin"), false) // breaks the streak
	s.SetContactOnline([]byte("erin"), true)
	s.SetContactOnline([]byte("erin"), true)
	// Streak restarts at 1 on the last online: only 2 consecutive so far,
	// below the threshold of 3: must not flip to false yet.
	if _, _, seenByPeer, _ := s.ContactStatus([]byte("erin")); seenByPeer != nil {
		t.Fatalf("streak broken by an offline cycle: seenByPeer = %v, want still nil", *seenByPeer)
	}
}

func TestSetContactOnlineDoesNotOverrideExistingTrueConfirmation(t *testing.T) {
	s := &State{}
	s.Config.ProbeRetryCount = 1
	s.SetContactSeenByPeer([]byte("frank")) // already confirmed true
	s.SetContactOnline([]byte("frank"), true)
	s.SetContactOnline([]byte("frank"), true)
	_, _, seenByPeer, _ := s.ContactStatus([]byte("frank"))
	if seenByPeer == nil || !*seenByPeer {
		t.Fatalf("seenByPeer with an existing true confirmation = %v, want it to stay true (never overwritten with false)", seenByPeer)
	}
}

func TestContactStateIsPerUsername(t *testing.T) {
	s := &State{}
	s.SetContactOnline([]byte("x"), true)
	s.SetContactSeenByPeer([]byte("y"))

	if online, known, _, _ := s.ContactStatus([]byte("y")); online || known {
		t.Fatal("x's online state leaked into y")
	}
	if _, _, seenByPeer, _ := s.ContactStatus([]byte("x")); seenByPeer != nil {
		t.Fatal("y's seenByPeer confirmation leaked into x")
	}
}

// --- probing guard -----------------------------------------------------------

func TestTryStartProbingGuardsConcurrentCycles(t *testing.T) {
	s := &State{}
	if !s.TryStartProbing() {
		t.Fatal("first TryStartProbing = false, want true")
	}
	if s.TryStartProbing() {
		t.Fatal("second TryStartProbing while the first is still active = true, want false")
	}
	s.StopProbing()
	if !s.TryStartProbing() {
		t.Fatal("TryStartProbing after StopProbing = false, want true")
	}
}

// --- Console log -------------------------------------------------------------

func TestAppendConsoleAndConsoleLines(t *testing.T) {
	s := &State{}
	s.AppendConsole("raw line")
	lines := s.ConsoleLines()
	if len(lines) != 1 || lines[0] != "raw line" {
		t.Fatalf("ConsoleLines() = %v, want [\"raw line\"]", lines)
	}
}

func TestConsoleLinesCapAtMax(t *testing.T) {
	s := &State{}
	def := config.Default().ConsoleMaxLines
	for range def + 50 {
		s.AppendConsole("x")
	}
	if got := len(s.ConsoleLines()); got != def {
		t.Fatalf("len(ConsoleLines()) = %d, want the default cap %d", got, def)
	}
	s.SetConsoleMaxLines(10)
	for i := range 20 {
		s.AppendConsole(fmt.Sprint(i))
	}
	lines := s.ConsoleLines()
	if len(lines) != 10 || lines[0] != "10" {
		t.Fatalf("with console_max_lines 10: %d lines, first %q, want the last 10", len(lines), lines[0])
	}
}

func TestAppendConsoleInvokesCallback(t *testing.T) {
	s := &State{}
	fired := 0
	s.SetOnConsole(func() { fired++ })
	s.AppendConsole("a")
	s.AppendConsole("b")
	if fired != 2 {
		t.Fatalf("onConsole callback called %d times, want 2", fired)
	}
	s.SetOnConsole(nil)
	s.AppendConsole("c")
	if fired != 2 {
		t.Fatal("callback called after being turned off (SetOnConsole(nil))")
	}
}

func TestAppendConsoleErrorSetsAlertOnlyWhenNotOnConsoleTab(t *testing.T) {
	s := &State{}
	s.SetActiveTab("contacts")
	s.AppendConsoleError("boom")
	if !s.ConsoleAlert() {
		t.Fatal("AppendConsoleError with a tab other than console active did not light the indicator")
	}

	s2 := &State{}
	s2.SetActiveTab("console")
	s2.AppendConsoleError("boom")
	if s2.ConsoleAlert() {
		t.Fatal("AppendConsoleError lit the indicator while the user is already on the Console")
	}
}

// --- Network log (cap + coalescing) -----------------------------------------

func TestNetworkLogLinesCapAtMax(t *testing.T) {
	s := &State{}
	for range maxNetworkLogLines + 30 {
		s.AppendNetworkLog("tor line")
	}
	if got := len(s.NetworkLogLines()); got != maxNetworkLogLines {
		t.Fatalf("len(NetworkLogLines()) = %d, want the cap %d", got, maxNetworkLogLines)
	}
}

func TestAppendNetworkLogOnlyNotifiesWhenNetworkTabActive(t *testing.T) {
	s := &State{}
	fired := 0
	s.SetOnNetworkLog(func() { fired++ })

	s.SetActiveTab("console")
	s.AppendNetworkLog("line 1")
	if fired != 0 {
		t.Fatalf("callback called with tab \"network\" not active: fired=%d, want 0", fired)
	}

	s.SetActiveTab("network")
	s.AppendNetworkLog("line 2")
	if fired != 1 {
		t.Fatalf("callback not called with tab \"network\" active: fired=%d, want 1", fired)
	}
}

func TestAppendNetworkLogCoalescesPendingRefresh(t *testing.T) {
	// Without coalescing, dozens of lines per second schedule as many
	// notifications even though none has been processed by the UI yet,
	// at most ONE must ever be "queued" at a time, until
	// NetworkRefreshStarting consumes it.
	s := &State{}
	s.SetActiveTab("network")
	fired := 0
	s.SetOnNetworkLog(func() { fired++ })

	s.AppendNetworkLog("line 1")
	s.AppendNetworkLog("line 2")
	s.AppendNetworkLog("line 3")
	if fired != 1 {
		t.Fatalf("notifications = %d with a refresh not yet consumed, want 1 (coalescing)", fired)
	}

	s.NetworkRefreshStarting()
	s.AppendNetworkLog("line 4")
	if fired != 2 {
		t.Fatalf("notifications after NetworkRefreshStarting = %d, want 2 (one new notification allowed)", fired)
	}
}

// --- Invite queue ------------------------------------------------------------

func TestInviteQueueEnqueueAndNext(t *testing.T) {
	s := &State{}
	s.EnqueueInvites([]shared.KnockPayload{{GroupID: "g1"}, {GroupID: "g2"}})

	k, ok := s.NextInvite()
	if !ok || k.GroupID != "g1" {
		t.Fatalf("NextInvite() = (%v, %v), want (g1, true)", k, ok)
	}

	// A second NextInvite while the first popup is still "showing" must be
	// self-healing: no second popup until the first one closes.
	if _, ok := s.NextInvite(); ok {
		t.Fatal("NextInvite() returned a second invite while one is already shown")
	}

	s.InviteDialogClosed()
	k, ok = s.NextInvite()
	if !ok || k.GroupID != "g2" {
		t.Fatalf("NextInvite() after InviteDialogClosed = (%v, %v), want (g2, true)", k, ok)
	}
}

func TestInviteQueueEmptyReturnsFalse(t *testing.T) {
	s := &State{}
	if _, ok := s.NextInvite(); ok {
		t.Fatal("NextInvite() on an empty queue = true, want false")
	}
}

func TestMarkInviteShowingBlocksAutomaticConsumer(t *testing.T) {
	s := &State{}
	s.EnqueueInvites([]shared.KnockPayload{{GroupID: "g1"}})
	// An invite is already shown (chosen from /grp-join) without going through NextInvite.
	s.MarkInviteShowing()

	if _, ok := s.NextInvite(); ok {
		t.Fatal("NextInvite() ignored MarkInviteShowing and showed a second popup")
	}
}

func TestPeekQueuedInvitesExcludesShownAndDoesNotMutate(t *testing.T) {
	s := &State{}
	s.EnqueueInvites([]shared.KnockPayload{{GroupID: "shown"}, {GroupID: "waiting1"}, {GroupID: "waiting2"}})
	if _, ok := s.NextInvite(); !ok {
		t.Fatal("setup: NextInvite() failed")
	}

	peeked := s.PeekQueuedInvites()
	if len(peeked) != 2 {
		t.Fatalf("PeekQueuedInvites() has %d items, want 2 (the one shown is excluded)", len(peeked))
	}
	if peeked[0].GroupID != "waiting1" || peeked[1].GroupID != "waiting2" {
		t.Fatalf("PeekQueuedInvites() = %v, unexpected order/content", peeked)
	}

	// Must return a COPY: mutating the result must not touch the internal queue.
	peeked[0].GroupID = "tampered"
	again := s.PeekQueuedInvites()
	if again[0].GroupID != "waiting1" {
		t.Fatal("PeekQueuedInvites() returned a slice shared with the internal state, not a copy")
	}
}

func TestRemoveQueuedInviteByGroupID(t *testing.T) {
	s := &State{}
	s.EnqueueInvites([]shared.KnockPayload{{GroupID: "a"}, {GroupID: "b"}, {GroupID: "c"}})

	removed, ok := s.RemoveQueuedInvite("b")
	if !ok || removed.GroupID != "b" {
		t.Fatalf("RemoveQueuedInvite(\"b\") = (%v, %v), want (b, true)", removed, ok)
	}
	remaining := s.PeekQueuedInvites()
	if len(remaining) != 2 || remaining[0].GroupID != "a" || remaining[1].GroupID != "c" {
		t.Fatalf("queue after removal = %v, want [a, c]", remaining)
	}

	if _, ok := s.RemoveQueuedInvite("does-not-exist"); ok {
		t.Fatal("RemoveQueuedInvite on a missing GroupID = true, want false")
	}
}

// --- Pending knocks (arrival buffer) -----------------------------------------

func TestPendingKnocksAddTakeAndCallback(t *testing.T) {
	s := &State{}
	fired := 0
	s.SetOnKnock(func() { fired++ })

	s.AddPendingKnock(shared.KnockPayload{GroupID: "g1"})
	s.AddPendingKnock(shared.KnockPayload{GroupID: "g2"})
	if fired != 2 {
		t.Fatalf("onKnock callback called %d times, want 2", fired)
	}

	got := s.TakePendingKnocks()
	if len(got) != 2 {
		t.Fatalf("TakePendingKnocks() ha %d elementi, want 2", len(got))
	}
	// Must empty the buffer.
	if got2 := s.TakePendingKnocks(); len(got2) != 0 {
		t.Fatalf("second TakePendingKnocks() has %d items, want 0 (buffer already drained)", len(got2))
	}
}

// --- Room registry ------------------------------------------------------------

func TestRoomRegistryLifecycle(t *testing.T) {
	s := &State{}
	room := &chat.RoomState{GroupID: "g1", Ctx: t.Context()}

	s.RegisterRoom(room)
	if got := s.RoomByGroupID("g1"); got != room {
		t.Fatal("RoomByGroupID did not find the room just registered")
	}
	if got := len(s.OpenRooms()); got != 1 {
		t.Fatalf("len(OpenRooms()) = %d, want 1", got)
	}

	s.UnregisterRoom("g1")
	if got := s.RoomByGroupID("g1"); got != nil {
		t.Fatal("RoomByGroupID still found the room after UnregisterRoom")
	}
}

func TestClearOpenRoomsEmptiesRegistry(t *testing.T) {
	s := &State{}
	s.RegisterRoom(&chat.RoomState{GroupID: "g1"})
	s.RegisterRoom(&chat.RoomState{GroupID: "g2"})
	s.ClearOpenRooms()
	if got := len(s.OpenRooms()); got != 0 {
		t.Fatalf("len(OpenRooms()) after ClearOpenRooms = %d, want 0", got)
	}
}

func TestOpenRoomsReturnsCopyNotLiveMap(t *testing.T) {
	s := &State{}
	s.RegisterRoom(&chat.RoomState{GroupID: "g1"})
	rooms := s.OpenRooms()
	rooms[0] = &chat.RoomState{GroupID: "tampered"}
	if got := s.RoomByGroupID("g1"); got == nil || got.GroupID != "g1" {
		t.Fatal("changing the OpenRooms() slice altered the internal state")
	}
}

// --- Tor in/out ---------------------------------------------------------------

func TestSetTorInNotifiesOnlyOnFalseToTrueTransition(t *testing.T) {
	s := &State{}
	fired := 0
	s.SetOnTorIn(func() { fired++ })

	s.SetTorIn()
	if !s.TorIn() || fired != 1 {
		t.Fatalf("after SetTorIn: TorIn()=%v fired=%d, want (true, 1)", s.TorIn(), fired)
	}
	s.SetTorIn() // already true: must not re-notify
	if fired != 1 {
		t.Fatalf("repeated SetTorIn notified again: fired=%d, want 1", fired)
	}
}

func TestResetTorInNotifiesOnTrueToFalseTransition(t *testing.T) {
	s := &State{}
	fired := 0
	s.SetOnTorIn(func() { fired++ })

	s.ResetTorIn() // already false: no-op, no notification
	if fired != 0 {
		t.Fatalf("ResetTorIn on a state already false notified: fired=%d, want 0", fired)
	}

	s.SetTorIn()
	fired = 0
	s.ResetTorIn()
	if s.TorIn() || fired != 1 {
		t.Fatalf("after ResetTorIn from true: TorIn()=%v fired=%d, want (false, 1)", s.TorIn(), fired)
	}
}

func TestSetAndGetTorOut(t *testing.T) {
	s := &State{}
	if s.TorOut() {
		t.Fatal("initial TorOut() = true, want false")
	}
	s.SetTorOut(true)
	if !s.TorOut() {
		t.Fatal("TorOut() after SetTorOut(true) = false, want true")
	}
}

// --- Active tab / console+room alert -------------------------------------------

func TestActiveTabDefaultsToEmpty(t *testing.T) {
	s := &State{}
	if got := s.ActiveTab(); got != "" {
		t.Fatalf("initial ActiveTab() = %q, want an empty string", got)
	}
	s.SetActiveTab("groups")
	if got := s.ActiveTab(); got != "groups" {
		t.Fatalf("ActiveTab() = %q, want \"groups\"", got)
	}
}

func TestRoomAlertPerGroupIDAndDelete(t *testing.T) {
	s := &State{}
	s.SetRoomAlert("g1", true)
	s.SetRoomAlert("g2", false)

	if !s.RoomAlert("g1") {
		t.Fatal("RoomAlert(g1) = false, want true")
	}
	if s.RoomAlert("g2") {
		t.Fatal("RoomAlert(g2) = true, want false")
	}
	if s.RoomAlert("never-seen") {
		t.Fatal("RoomAlert on a groupID never set = true, want false")
	}

	s.DeleteRoomAlert("g1")
	if s.RoomAlert("g1") {
		t.Fatal("RoomAlert(g1) after DeleteRoomAlert = true, want false")
	}
}

// --- AddressFromPub: dispatch Tor/I2P -------------------------------------------

func TestDerivedAddressFromPubDispatchesOnNetworkName(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	sTor := &State{NetworkName: "Tor"}
	torAddr := sTor.DerivedAddressFromPub(pub)
	wantTor := shared.OnionAddressFromPub(pub)
	if torAddr != wantTor {
		t.Fatalf("DerivedAddressFromPub with NetworkName=Tor = %q, want %q (OnionAddressFromPub)", torAddr, wantTor)
	}

	sI2P := &State{NetworkName: "I2P"}
	i2pAddr := sI2P.DerivedAddressFromPub(pub)
	wantI2P, err := shared.I2PAddressFromPub(pub)
	if err != nil {
		t.Fatalf("I2PAddressFromPub: %v", err)
	}
	if i2pAddr != wantI2P {
		t.Fatalf("DerivedAddressFromPub with NetworkName=I2P = %q, want %q (I2PAddressFromPub)", i2pAddr, wantI2P)
	}

	if torAddr == i2pAddr {
		t.Fatal("the Tor and I2P addresses of the same key are equal: the dispatch is not switching algorithm")
	}
}

// --- PopulateRelKeys -------------------------------------------------------------

// --- Concurrency smoke test ------------------------------------------------------

// TestContactStateConcurrentAccessNoRace exercises SetContactOnline/
// SetContactSeenByPeer/ContactStatus from multiple goroutines in parallel:
// meant to be run with `go test -race`; it checks no specific final value
// (interleaving order isn't deterministic), only the absence of a data
// race on the shared maps.
func TestContactStateConcurrentAccessNoRace(t *testing.T) {
	s := &State{}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			s.SetContactOnline([]byte("racer"), n%2 == 0)
			s.SetContactSeenByPeer([]byte("racer"))
			s.ContactStatus([]byte("racer"))
		}(i)
	}
	wg.Wait()
}

// --- PendingInvite -----------------------------------------------------------

// TestQueuePendingInviteAndRetryPendingInvites covers the Android equivalent
// of tui.go:queuePendingInvite/retryPendingInvites: an invite toward a
// contact not yet ready (ReadyDevices() empty) is queued instead of failing
// outright, and runs on its own (Retry) as soon as RetryPendingInvites finds
// it ready, never before.
func TestQueuePendingInviteAndRetryPendingInvites(t *testing.T) {
	ks, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	bobPub := bob.IdentityPubKey()
	// No graph yet: no valid device of bob is known.
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})
	s := &State{KS: ks}

	var retried bool
	s.QueuePendingInvite("test-label", [][]byte{bobPub}, func() { retried = true })

	s.pendingInvitesMu.Lock()
	n := len(s.pendingInvites)
	s.pendingInvitesMu.Unlock()
	if n != 1 {
		t.Fatalf("expected exactly one queued invite, got %d", n)
	}
	found := false
	for _, l := range s.ConsoleLines() {
		if strings.Contains(l, "test-label") && strings.Contains(l, "bob") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a queued-invite console notice mentioning test-label and bob, got %v", s.ConsoleLines())
	}

	// bob is not ready yet: a retry must not fire.
	s.RetryPendingInvites(bobPub)
	if retried {
		t.Fatal("retry must not fire before bob is ready")
	}

	// bob becomes ready: his card brings a valid device.
	card, err := bob.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ks.AddContact(c)

	s.RetryQueued()
	if !retried {
		t.Fatal("expected the retry to fire once bob becomes ready")
	}
	s.pendingInvitesMu.Lock()
	n = len(s.pendingInvites)
	s.pendingInvitesMu.Unlock()
	if n != 0 {
		t.Errorf("expected the queue to be drained after the retry, got %d entries left", n)
	}
}

// TestSweepExpiredPendingInvitesDropsAndNotifies covers the Android
// equivalent of desktop's sweep (case probeResultMsg, tui.go): an invite
// whose deadline has already passed is discarded, never a retry, only a
// Console warning, called by security.Once at the end of every probe cycle.
func TestSweepExpiredPendingInvitesDropsAndNotifies(t *testing.T) {
	s := &State{
		pendingInvites: []*PendingInvite{
			{
				Label:    "test-label",
				Pending:  map[shared.HexKey]string{"carol-key": "carol"},
				Retry:    func() { t.Error("retry must never run on an expired invite") },
				Deadline: time.Now().Add(-time.Minute),
			},
		},
	}
	s.SweepExpiredPendingInvites()

	s.pendingInvitesMu.Lock()
	n := len(s.pendingInvites)
	s.pendingInvitesMu.Unlock()
	if n != 0 {
		t.Fatalf("expected the expired invite to be dropped, got %d left", n)
	}
	found := false
	for _, l := range s.ConsoleLines() {
		if strings.Contains(l, "test-label") && strings.Contains(l, "carol") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a timeout console notice mentioning test-label and carol, got %v", s.ConsoleLines())
	}
}

// TestSwapConsoleKeepsOnlyWhatASwapKeeps: at a swap to the decoy the
// Console keeps the neutral lines, rewrites the own-address line with the
// decoy's address and drops every line tied to the old identity.
func TestSwapConsoleKeepsOnlyWhatASwapKeeps(t *testing.T) {
	s := &State{}
	s.AppendConsoleNeutral("neutrino v1")
	s.AppendConsoleOwnAddress("12:00 [3/3] Ready! Listening on real.onion (0s)", "real.onion")
	s.AppendConsoleEvent("contact added: bob")
	s.AppendConsoleEventNeutral("Probe activation")
	s.AppendConsole("untagged")

	s.SwapConsole("decoy.onion")
	got := s.ConsoleLines()
	if len(got) != 3 || got[0] != "neutrino v1" || got[1] != "12:00 [3/3] Ready! Listening on decoy.onion (0s)" || !strings.HasSuffix(got[2], "Probe activation") {
		t.Fatalf("Console after swap = %q", got)
	}
}

// --- Invites resent by the host -----------------------------------------------

// An invite to a room whose first connection is in progress, or that is
// open, is dropped; once the room is gone it is queued again.
func TestInviteForOpenOrJoiningRoomDropped(t *testing.T) {
	s := &State{}
	k := shared.KnockPayload{GroupID: "g-room", FromUsername: "bob"}
	s.SetJoining("g-room", true)
	s.AddPendingKnock(k)
	if n := len(s.TakePendingKnocks()); n != 0 {
		t.Fatalf("invite queued while joining: %d", n)
	}
	s.SetJoining("g-room", false)
	s.RegisterRoom(&chat.RoomState{GroupID: "g-room"})
	s.AddPendingKnock(k)
	if n := len(s.TakePendingKnocks()); n != 0 {
		t.Fatalf("invite queued for an open room: %d", n)
	}
	s.UnregisterRoom("g-room")
	s.AddPendingKnock(k)
	if n := len(s.TakePendingKnocks()); n != 1 {
		t.Fatalf("invite for a closed room: queued %d, want 1", n)
	}
}

// Copies of the same invite leave a single entry, and an entry queued
// before the room was accepted is never shown.
func TestResentInviteSingleEntry(t *testing.T) {
	s := &State{}
	k := shared.KnockPayload{GroupID: "g-room", FromUsername: "bob"}
	s.AddPendingKnock(k)
	s.AddPendingKnock(k)
	knocks := s.TakePendingKnocks()
	if len(knocks) != 1 {
		t.Fatalf("pending knocks = %d, want 1", len(knocks))
	}
	s.EnqueueInvites(knocks)
	s.EnqueueInvites([]shared.KnockPayload{k})
	if n := len(s.PeekQueuedInvites()); n != 1 {
		t.Fatalf("queued invites = %d, want 1", n)
	}
	s.SetJoining("g-room", true)
	if _, ok := s.NextInvite(); ok {
		t.Fatal("invite shown for a room already joining")
	}
}

// AddressFromPub gives this device's own address for the open identity
// and the address of a contact's first valid device, from its card.
func TestAddressFromPubUsesDeviceKeys(t *testing.T) {
	me, err := keystore.New("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, _ := keystore.New("bob")
	card, _ := bob.OwnCard()
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	me.AddContact(c)
	s := &State{NetworkName: "I2P", KS: me}
	me.SetNetKind(s.NetKind())
	bob.SetNetKind(s.NetKind())
	if got := s.AddressFromPub(me.IdentityPubKey()); got == "" || got != me.OwnAddress() {
		t.Fatalf("own address %q", got)
	}
	if got := s.AddressFromPub(bob.IdentityPubKey()); got == "" || got != bob.OwnAddress() {
		t.Fatalf("contact address %q, want %q", got, bob.OwnAddress())
	}
}

// TestTakeBootHeaderOncePerConsole: the boot header is written once per
// Console, again only after ResetIdentityState empties it.
func TestTakeBootHeaderOncePerConsole(t *testing.T) {
	s := &State{}
	if !s.TakeBootHeader() {
		t.Fatal("first attempt: want the header")
	}
	if s.TakeBootHeader() {
		t.Fatal("second attempt (after Cancel): header repeated")
	}
	s.ResetIdentityState()
	if !s.TakeBootHeader() {
		t.Fatal("after ResetIdentityState: want the header again")
	}
}

// TestQueuePendingJoinRunsWhenHostReady: an invite accepted while its
// host has no valid device is queued, not dropped (tui.go: joinKnock),
// joins on its own once the host is ready, and expires with a Console
// error past its deadline.
func TestQueuePendingJoinRunsWhenHostReady(t *testing.T) {
	ks, _ := keystore.New("alice")
	bob, _ := keystore.New("bob")
	bobPub := bob.IdentityPubKey()
	ks.AddContact(keystore.Contact{Username: "bob", IdentityPub: bobPub})
	s := &State{KS: ks}

	joined := 0
	s.QueuePendingJoin(&PendingJoin{HostPub: bobPub, HostName: "bob", GroupID: "g1", Join: func() { joined++ }})
	s.QueuePendingJoin(&PendingJoin{HostPub: bobPub, HostName: "bob", GroupID: "g1", Join: func() { joined++ }})
	s.RetryQueued()
	if joined != 0 {
		t.Fatal("joined before the host had a valid device")
	}
	card, _ := bob.OwnCard()
	c, err := keystore.ContactFromCard("bob", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ks.AddContact(c)
	s.RetryQueued()
	if joined != 1 {
		t.Fatalf("joined %d times once the host was ready, want 1 (a resent invite replaces the queued one)", joined)
	}

	s.QueuePendingJoin(&PendingJoin{HostPub: []byte("carol-pub-carol-pub-carol-pub-12"), HostName: "carol", GroupID: "g2", Join: func() { joined++ }})
	s.pendingInvitesMu.Lock()
	s.pendingJoins[0].Deadline = time.Now().Add(-time.Second)
	s.pendingInvitesMu.Unlock()
	s.SweepExpiredPendingInvites()
	found := false
	for _, l := range s.ConsoleLines() {
		if strings.Contains(l, "carol") && strings.Contains(l, "expired") {
			found = true
		}
	}
	if !found || len(s.pendingJoins) != 0 {
		t.Fatalf("expired join not reported or still queued: %q", s.ConsoleLines())
	}
}
