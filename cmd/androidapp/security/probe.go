package security

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// probeCfg holds the probe and knock parameters set from Advanced
// settings, a package variable as chat.fileCfg. SetProbeConfig is called
// once by netboot.Start, BEFORE RunProbeLoop starts.
var probeCfg = config.Default()

// SetProbeConfig applies the loaded configuration (or the defaults) to the
// probe and knock parameters, as cmd/main.go passes
// cfg.Active.../cfg.ProbeRetry.../cfg.KnockHttpTimeout to TUIParams.
func SetProbeConfig(cfg config.Config) {
	probeCfg = cfg
}

// AndroidDefaultConfig returns config.Default() with one platform-specific
// change: TorProbeInterval "10s" instead of "5m". The shared default suits
// the desktop (an almost free check through the Tor control port); on
// Android the same cycle (RunTorHealthLoop) also updates the Tor/I2P status
// indicator in the UI almost in real time. Used both by netboot.Start (the
// default written at first start, when config.json does not exist yet) and
// by the "Restore defaults" button of Advanced settings.
func AndroidDefaultConfig() config.Config {
	cfg := config.Default()
	cfg.TorProbeInterval = "10s"
	return cfg
}

const (
	// selfProbeRetryDelay/selfProbeRetryCount: close retries INSIDE a
	// single SelfProbe round. They have no config.Config field: the concept
	// is internal to a single HTTP attempt, not a cycle.
	selfProbeRetryDelay = 2 * time.Second
	selfProbeRetryCount = 2
)

// runInitialThenTicker calls fire() once after initialDelay (if > 0) and
// then every interval counted from that first call, until ctx closes: the
// same "initial delay, then steady period" pattern as the desktop
// (tickActiveMsg, tickTorProbeMsg). The ticker starts only after the
// first call, so an initialDelay equal to interval never fires twice at
// the same moment.
func runInitialThenTicker(ctx context.Context, initialDelay, interval time.Duration, fire func()) {
	if initialDelay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(initialDelay):
		}
		fire()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fire()
		}
	}
}

// RunProbeLoop starts the periodic reachability/probe_ping cycle
// toward every contact, the equivalent of tickActive+cmdActiveSilent in
// tui.go. Started once for the life of the process (by netboot.Start, with
// the local server's ctx).
func RunProbeLoop(ctx context.Context, st *appstate.State) {
	runInitialThenTicker(ctx, probeCfg.ActiveInitialDelayDuration(), probeCfg.ActiveDuration(), func() {
		if !st.TryStartProbing() {
			return
		}
		st.AppendConsoleEventNeutral(i18n.T("tui.probe_activated"))
		Once(ctx, st)
		st.StopProbing()
	})
}

// SelfProbe sends a "self_probe" knock to our own hidden service, as
// probeSelfKnock on desktop. A failed attempt is written in the network
// log (logSelfProbe); "in" turns green when the knock arrives (Dispatch).
func SelfProbe(ctx context.Context, st *appstate.State) {
	ks := st.KS
	if st.Transport == nil || st.MyAddr == "" || ks == nil {
		return
	}
	attempts := selfProbeRetryCount + 1
	myPub := ks.IdentityPubKey()
	payload, err := ks.SealKnockTo(myPub, st.MyAddr, shared.KnockPayload{
		Type:            "self_probe",
		FromUsername:    ks.Username,
		FromIdentityPub: myPub,
	})
	if err != nil {
		logSelfProbe(st, 1, attempts, err)
		return
	}
	dial, err := st.Transport.DialerForToken(ctx, "self-probe")
	if err != nil {
		logSelfProbe(st, 1, attempts, err)
		return
	}
	httpCli := &http.Client{
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:   probeCfg.SelfKnockTimeoutDuration(),
	}
	for i := 0; i < attempts; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+st.MyAddr+"/knock", strings.NewReader(payload))
		if err != nil {
			logSelfProbe(st, i+1, attempts, err)
			return
		}
		resp, err := httpCli.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body) //nolint:errcheck
			resp.Body.Close()
			// 202 is the only answer of a knock taken in; any other one
			// (rate limit, busy queue, bad request) is a failed check.
			if resp.StatusCode == http.StatusAccepted {
				logSelfProbe(st, i+1, attempts, nil)
				return
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if ctx.Err() != nil {
			return
		}
		logSelfProbe(st, i+1, attempts, err)
		if i == attempts-1 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(selfProbeRetryDelay):
		}
	}
}

// selfProbeLast is the last failure of the self-check written in the
// network log, so a failure repeating the same way is written once.
var selfProbeLast struct {
	mu  sync.Mutex
	msg string
}

// logSelfProbe writes a failed attempt of the self-check in the network
// log, unless the previous one failed the same way; err nil clears it.
func logSelfProbe(st *appstate.State, attempt, attempts int, err error) {
	selfProbeLast.mu.Lock()
	defer selfProbeLast.mu.Unlock()
	if err == nil {
		selfProbeLast.msg = ""
		return
	}
	msg := err.Error()
	if msg == selfProbeLast.msg {
		return
	}
	selfProbeLast.msg = msg
	st.AppendNetworkLog(fmt.Sprintf(i18n.T("tui.self_probe_failed"), attempt, attempts, err))
}

// RunTorHealthLoop keeps st.TorOut()/st.TorIn() up to date in the
// background for the life of the process, the Android equivalent of
// tickTorProbeMsg on desktop. Its interval comes from TorProbeInterval
// (Android default "10s", see AndroidDefaultConfig).
func RunTorHealthLoop(ctx context.Context, st *appstate.State) {
	runInitialThenTicker(ctx, probeCfg.TorProbeInitialDelayDuration(), probeCfg.TorProbeIntervalDuration(), func() {
		checkTorHealth(ctx, st)
	})
}

func checkTorHealth(ctx context.Context, st *appstate.State) {
	if st.Transport == nil {
		return
	}
	up := hasCircuitsWithRetry(st.Transport)
	// A change of the outgoing state is written in the network log, as
	// the Tor tab on desktop (torProbeResultMsg).
	if prev := st.TorOut(); prev != up {
		if up {
			st.AppendNetworkLog(i18n.T("tui.tor_out_active"))
		} else {
			st.AppendNetworkLog(i18n.T("tui.tor_no_circuit"))
		}
	}
	st.SetTorOut(up)
	// H.S. as the desktop's torProbeResultMsg: its changes go to the log.
	if hs := st.Transport.HSHealthy(); hs != st.HSUp() {
		if hs {
			st.AppendNetworkLog(i18n.T("tui.hs_up"))
		} else {
			st.AppendNetworkLog(i18n.T("tui.hs_down"))
		}
		st.SetHSUp(hs)
	}
	if !up {
		st.ResetTorIn()
	}
	// The indicators are drawn now: the self-check below can take minutes
	// (its retries, each up to self_knock_timeout), and "in" is drawn on
	// its own when a knock arrives (SetTorIn).
	st.FireNetworkTick()
	if up && !st.TorIn() {
		SelfProbe(ctx, st)
		st.FireNetworkTick()
	}
}

// RunWarmupLoop keeps the circuits toward every contact built, as
// warmupMsg/cmdWarmupCircuits on desktop: every warmup_interval a short
// connection to each contact's address, so the first invite or knock
// toward it doesn't wait for Tor to build a new circuit.
func RunWarmupLoop(ctx context.Context, st *appstate.State) {
	runInitialThenTicker(ctx, probeCfg.WarmupInitialDelayDuration(), probeCfg.WarmupIntervalDuration(), func() {
		Warmup(ctx, st)
	})
}

// Warmup runs one warm-up round toward every contact, within
// warmup_timeout.
func Warmup(ctx context.Context, st *appstate.State) {
	ks := st.KS
	if ks == nil || st.Transport == nil {
		return
	}
	contacts := ks.LiveContacts()
	if len(contacts) == 0 {
		return
	}
	dial := st.Transport.DialContext
	wctx, cancel := context.WithTimeout(ctx, probeCfg.WarmupTimeoutDuration())
	defer cancel()
	var wg sync.WaitGroup
	for _, c := range contacts {
		addr := st.AddressFromPub(c.IdentityPub)
		if addr == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if conn, err := dialWithRetry(wctx, dial, addr+":80"); err == nil {
				conn.Close()
			}
		}()
	}
	wg.Wait()
}

// RunSelfProbeLoop checks inbound reachability again every
// self_probe_interval while "in" is confirmed, as tickSelfProbeMsg on
// desktop: a knock to our own address, and no inbound knock within
// self_knock_timeout (plus a few seconds for one answered at the last
// moment) means our address is no longer reachable: "in" turns red and
// the network log says so. An unconfirmed "in" is already probed at every
// circuit check (checkTorHealth).
func RunSelfProbeLoop(ctx context.Context, st *appstate.State) {
	interval := probeCfg.SelfProbeIntervalDuration()
	runInitialThenTicker(ctx, interval, interval, func() {
		if !st.TorOut() || !st.TorIn() {
			return
		}
		sent := time.Now()
		SelfProbe(ctx, st)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(sent.Add(probeCfg.SelfKnockTimeoutDuration() + 5*time.Second))):
		}
		if st.TorIn() && st.TorInAt().Before(sent) {
			st.ResetTorIn()
			st.AppendNetworkLog(i18n.T("tui.tor_in_lost"))
			st.FireNetworkTick()
		}
	})
}

// hasCircuitsWithRetry retries HasCircuits() before concluding the
// circuits are really down.
func hasCircuitsWithRetry(t interface{ HasCircuits() bool }) bool {
	for i := 0; i <= probeCfg.ProbeRetryCountOrDefault(); i++ {
		if t.HasCircuits() {
			return true
		}
		if i < probeCfg.ProbeRetryCountOrDefault() {
			time.Sleep(probeCfg.ProbeRetryDelayDuration())
		}
	}
	return false
}

// Once runs a single probe cycle toward every known contact, as
// probeContacts in tui.go: for each, a TCP reachability dial through Tor
// to its address, then probe_ping if online, and root_rotate to each of
// its valid devices reachable at its own address while a substitution of
// this identity's root is pending toward it. Also run by hand (ByHand).
// It returns the names of the contacts found online and offline.
func Once(ctx context.Context, st *appstate.State) (online, offline []string) {
	// Sweep of expired queued invites: no endless wait, as for a file offer
	// never accepted. Done here (periodic probe cycle), not by a dedicated
	// ticker, with the same InviteTimeout as the invite knock. Unconditional,
	// BEFORE any early return below (no contacts, no keystore): a queued
	// invite must expire even when this round has nothing else to do.
	st.SweepExpiredPendingInvites()

	ks, session := st.KS, st.Session
	if ks == nil || session == nil {
		return nil, nil
	}
	defer st.FireRestoreAsk()
	defer st.FireProbeAsk()
	defer reportValidDevices(st, ks)
	if ks.RaiseThresholdIfDue() && st.SaveKS() == nil {
		if st.Transport != nil {
			devicenet.PushGraphNews(ctx, ks, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
		}
		if st.Device != nil {
			st.Device.Saved()
		}
	}
	ksPath := st.KsPath
	contacts := ks.LiveContacts()
	// No network yet (st.Transport is set when the bootstrap completes):
	// nothing to dial.
	if len(contacts) == 0 || st.Transport == nil {
		return nil, nil
	}
	dial := st.Transport.DialContext

	myUsername := ks.Username
	myPub := ks.IdentityPubKey()
	myMLKEMPub := ks.MLKEMPubBytes()
	myAddr := st.MyAddr

	// rootPendingSet/oldPub, as probeContacts in tui.go: a contact still in
	// Keystore.RootRotationPendingContacts still has our OLD root in its
	// address book. The static-static DH mutuality tag matches only if signed
	// with the key it already knows, so EVERY knock toward it (not only
	// root_rotate) is tagged and declared with the OLD root until it applies
	// the announcement.
	rootPendingSet := make(map[shared.HexKey]bool, len(ks.RootRotationPendingContacts))
	for _, p := range ks.RootRotationPendingContacts {
		rootPendingSet[shared.KeyOf(p)] = true
	}
	oldPub := ks.OldIdentityPub()
	pubFor := func(pub []byte) ed25519.PublicKey {
		if rootPendingSet[shared.KeyOf(pub)] && oldPub != nil {
			return oldPub
		}
		return myPub
	}

	pctx, cancel := context.WithTimeout(ctx, probeCfg.ProbeContactsTimeoutDuration())
	defer cancel()

	var seenMu sync.Mutex
	seenNow := make(map[shared.HexKey]time.Time, len(contacts))
	var onlineNames, offlineNames []string
	answered := make(map[shared.HexKey]bool, len(contacts))
	result := func() ([]string, []string) {
		seenMu.Lock()
		defer seenMu.Unlock()
		on, off := slices.Clone(onlineNames), slices.Clone(offlineNames)
		slices.Sort(on)
		slices.Sort(off)
		return on, off
	}

	var wg int
	done := make(chan struct{}, len(contacts))
	for _, c := range contacts {
		wg++
		go func() {
			defer func() { done <- struct{}{} }()
			if len(c.IdentityPub) != 32 {
				return
			}
			netAddr := st.AddressFromPub(c.IdentityPub)
			usePub := pubFor(c.IdentityPub)
			conn, err := dialWithRetry(pctx, dial, netAddr+":80")
			online := err == nil
			seenMu.Lock()
			if answered[shared.KeyOf(c.IdentityPub)] {
				// already counted unreachable at the cycle's timeout
				seenMu.Unlock()
				if online {
					conn.Close()
				}
				return
			}
			answered[shared.KeyOf(c.IdentityPub)] = true
			st.SetContactOnline(c.IdentityPub, online)
			if online {
				onlineNames = append(onlineNames, c.DisplayName())
			} else {
				offlineNames = append(offlineNames, c.DisplayName())
			}
			seenMu.Unlock()
			if online {
				conn.Close()
				now := time.Now()
				seenMu.Lock()
				seenNow[shared.KeyOf(c.IdentityPub)] = now
				seenMu.Unlock()
				sendProbePing(ks.SealKnockTo, dial, netAddr, c.IdentityPub, myUsername, usePub, myMLKEMPub, myAddr)
			}

			// root_rotate: the substitution of this identity's root rides in
			// the knock's envelope, resent to every valid device of the
			// contact reachable in this very cycle, until the contact
			// confirms (RootRotationPendingContacts, root_rotate_ack), as
			// probeContacts in tui.go.
			if rootPendingSet[shared.KeyOf(c.IdentityPub)] {
				addrs := ks.ContactAddresses(c.IdentityPub)
				if len(addrs) == 0 {
					addrs = []string{netAddr}
				}
				for _, devAddr := range addrs {
					if devAddr == netAddr {
						if !online {
							continue
						}
					} else {
						dconn, derr := dialWithRetry(pctx, dial, devAddr+":80")
						if derr != nil {
							continue
						}
						dconn.Close()
					}
					sendRootRotate(ks.SealKnockTo, dial, devAddr, c.IdentityPub, myUsername, usePub, myMLKEMPub, myAddr)
				}
			}
		}()
	}
	for i := 0; i < wg; i++ {
		select {
		case <-done:
		case <-pctx.Done():
			// A contact that did not answer within the cycle's timeout (a
			// dial to a dead onion can outlast it) is unreachable in this
			// cycle, never left out with its previous state, as
			// probeContacts in tui.go.
			seenMu.Lock()
			for _, c := range contacts {
				if len(c.IdentityPub) == 32 && !answered[shared.KeyOf(c.IdentityPub)] {
					answered[shared.KeyOf(c.IdentityPub)] = true
					st.SetContactOnline(c.IdentityPub, false)
					offlineNames = append(offlineNames, c.DisplayName())
				}
			}
			seenMu.Unlock()
			if ks.UpdateContactsLastSeen(seenNow) {
				_ = session.SaveSlot(ksPath)
			}
			st.FireContactsTick()
			return result()
		}
	}
	if ks.UpdateContactsLastSeen(seenNow) {
		_ = session.SaveSlot(ksPath)
	}
	st.FireContactsTick()
	st.RetryQueued()
	return result()
}

// ByHand is the probe cycle started by hand ("Probe contacts now",
// /cnt-active), as cmdActive in tui.go: without contacts an error in the
// Console; with a cycle already running a notice; otherwise "Probe
// activation" at once and, at the end, the contacts online and offline.
func ByHand(ctx context.Context, st *appstate.State) {
	if st.KS == nil || len(st.KS.LiveContacts()) == 0 {
		st.AppendConsoleError(i18n.T("tui.err_no_contacts_configured"))
		return
	}
	if !st.TryStartProbing() {
		st.AppendConsoleEvent(i18n.T("tui.probe_in_progress"))
		return
	}
	st.AppendConsoleEventNeutral(i18n.T("tui.probe_activated"))
	go func() {
		defer st.StopProbing()
		online, offline := Once(ctx, st)
		if len(online) > 0 {
			st.AppendConsoleEventTone("● online: "+strings.Join(online, ", "), appstate.ToneOK)
		}
		if len(offline) > 0 {
			st.AppendConsoleEventTone(fmt.Sprintf(i18n.T("tui.probe_result_offline"), strings.Join(offline, ", ")), appstate.ToneError)
		}
		if len(online) == 0 && len(offline) == 0 {
			st.AppendConsoleEvent(i18n.T("tui.probe_no_contacts"))
		}
	}()
}

// sendRootRotate sends the "root_rotate" knock, whose envelope carries the
// substitution of this identity's root, to ONE contact, as sendRootRotate
// in tui.go.
func sendRootRotate(seal knockSealer, dial func(context.Context, string, string) (net.Conn, error),
	netAddr string, recipientPub ed25519.PublicKey,
	myUsername string, myPub ed25519.PublicKey, myMLKEMPub []byte, myAddr string) {
	kp := shared.KnockPayload{
		Type:            "root_rotate",
		FromUsername:    myUsername,
		FromIdentityPub: myPub,
		MLKEMPub:        myMLKEMPub,
		FromAddr:        myAddr,
	}
	postKnockTagged(dial, netAddr, recipientPub, seal, kp)
}

// sendRootRotateAck sends the fire-and-forget "root_rotate_ack" knock to
// the contact that has just announced a valid root rotation.
// FromIdentityPub is ALWAYS our stable current identity (we are answering,
// not announcing our own). As sendRootRotateAck in tui.go.
func sendRootRotateAck(seal knockSealer, dial func(context.Context, string, string) (net.Conn, error),
	netAddr string, recipientPub ed25519.PublicKey,
	myUsername string, myPub ed25519.PublicKey) {
	kp := shared.KnockPayload{
		Type:            "root_rotate_ack",
		FromUsername:    myUsername,
		FromIdentityPub: myPub,
	}
	postKnockTagged(dial, netAddr, recipientPub, seal, kp)
}

// dialWithRetry tries the dial up to probeCfg.ProbeRetryCountOrDefault()
// times, the delay between attempts doubling each time, as dialWithRetry
// in tui.go: an attempt succeeds only once the peer answers on the
// connection (shared.PeerAnswers).
func dialWithRetry(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr string) (net.Conn, error) {
	var lastErr error
	delay := probeCfg.ProbeRetryDelayDuration()
	for i := 1; i <= probeCfg.ProbeRetryCountOrDefault(); i++ {
		conn, err := dial(ctx, "tcp", addr)
		if err == nil {
			if err = shared.PeerAnswers(ctx, conn); err == nil {
				return conn, nil
			}
			conn.Close()
		}
		lastErr = err
		if i == probeCfg.ProbeRetryCountOrDefault() {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
	return nil, lastErr
}

// sendProbePing sends a "probe_ping" knock to the contact
// (fire-and-forget): the dedicated reachability ping ("seen by"), sent to
// every online contact at each Once() cycle and by hand through
// /cnt-active, as sendProbePing in tui.go. No rotation semantics: the
// receiver only answers with a probe_ack.
func sendProbePing(seal knockSealer, dial func(context.Context, string, string) (net.Conn, error),
	netAddr string, recipientPub ed25519.PublicKey,
	myUsername string, myPub ed25519.PublicKey, myMLKEMPub []byte, myAddr string) {
	kp := shared.KnockPayload{
		Type:            "probe_ping",
		FromUsername:    myUsername,
		FromIdentityPub: myPub,
		MLKEMPub:        myMLKEMPub,
		FromAddr:        myAddr,
	}
	postKnockTagged(dial, netAddr, recipientPub, seal, kp)
}

// sendProbeAck answers a probe_ping with a two-way reachability signal, as
// sendProbeAck in tui.go.
func sendProbeAck(seal knockSealer, dial func(context.Context, string, string) (net.Conn, error),
	toAddr string, toPub ed25519.PublicKey, myUsername string, myPub ed25519.PublicKey) {
	postKnockTagged(dial, toAddr, toPub, seal, shared.KnockPayload{
		Type:            "probe_ack",
		FromUsername:    myUsername,
		FromIdentityPub: myPub,
		Now:             time.Now().UTC().Unix(),
	})
}

// knockSealer seals a knock for the device at an address of an identity
// (keystore.Keystore.SealKnockTo).
type knockSealer func(recipientPub ed25519.PublicKey, addr string, kp shared.KnockPayload) (string, error)

// postKnockTagged seals kp for the device at netAddr of recipientPub and
// posts it: the scheme shared by sendProbePing/sendProbeAck/
// sendRootRotate. Silent on any error (fire-and-forget, as all callers).
func postKnockTagged(dial func(context.Context, string, string) (net.Conn, error),
	netAddr string, recipientPub ed25519.PublicKey, seal knockSealer,
	kp shared.KnockPayload) {
	payload, err := seal(recipientPub, netAddr, kp)
	if err != nil {
		return
	}
	postKnock(dial, netAddr, payload)
}

// postDeviceSyncTagged seals kp for the sibling device at netAddr and
// sends it through the device-sync endpoint (client.PostDeviceSync),
// whose body may carry the whole address book.
func postDeviceSyncTagged(dial func(context.Context, string, string) (net.Conn, error),
	netAddr string, ks *keystore.Keystore, kp shared.KnockPayload) error {
	payload, err := ks.SealKnockTo(ks.IdentityPubKey(), netAddr, kp)
	if err != nil {
		return err
	}
	return client.PostDeviceSync(context.Background(), dial, netAddr, payload, probeCfg.KnockHttpTimeoutDuration())
}

func postKnock(dial func(context.Context, string, string) (net.Conn, error), netAddr, payload string) bool {
	httpCli := &http.Client{
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:   probeCfg.KnockHttpTimeoutDuration(),
	}
	resp, err := httpCli.Post("http://"+netAddr+"/knock", "text/plain", strings.NewReader(payload))
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck
	resp.Body.Close()
	return true
}

// reportValidDevices writes the case text in Console when the number of
// valid devices of the identity changed since the last probe cycle, as
// reportValidDevices in the TUI. ks is the identity the cycle ran for:
// nothing is written once another identity is open, or none.
func reportValidDevices(st *appstate.State, ks *keystore.Keystore) {
	if st.KS != ks {
		return
	}
	sum := ks.OwnSummaryNow()
	prev := st.LastValidDevices
	st.LastValidDevices = sum.Valid
	if prev == 0 || sum.Valid == prev {
		return
	}
	st.AppendConsoleEvent(fmt.Sprintf(i18n.T("devices.case_now"), sum.Valid))
	for _, l := range devicenet.CaseLines(sum.Valid, sum.Threshold) {
		st.AppendConsoleEvent(l)
	}
	if l := devicenet.MissingLine(sum.Valid, sum.Threshold); l != "" {
		st.AppendConsoleEvent(l)
	}
}
