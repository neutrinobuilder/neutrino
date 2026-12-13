//go:build neutrino_agent && !race

// End-to-end scenarios between the Android app and a desktop instance:
// the Android app runs in this process (its real pages, driven through
// uiHarness), the desktop is a real neutrino process in agent mode, both
// on the transport NEUTRINO_E2E_NET selects: loopback (default), tor or
// i2p, the latter two with the Tor/i2pd embedded for the host. Run with:
//
//	go test -tags=neutrino_agent -run E2E ./screens/
//	NEUTRINO_E2E_NET=i2p go test -tags=neutrino_agent -run E2E -timeout 180m ./screens/

package screens

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"

	"neutrino/androidapp/chat"
	"neutrino/androidapp/netboot"
	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/indoor"
	"neutrino/internal/shared"
	"neutrino/internal/tornode"
	"neutrino/internal/transport"
)

// Timeouts of the scenarios: e2eStart bounds the network startup of an
// instance (the agent socket opens and the Android "Connect" completes
// only after the bootstrap and the hidden service publication). On tor
// and i2p they cover circuit and tunnel setup, as in the desktop e2e
// harness (internal/e2e).
var (
	e2eShort = 20 * time.Second
	e2eLong  = 90 * time.Second
	e2eStart = 20 * time.Second
)

// e2eNet is the transport of every instance, from NEUTRINO_E2E_NET.
var (
	e2eNet     = transport.KindLoopback
	e2eNetOnce sync.Once
	e2eNetErr  error
)

// selectE2ENet reads NEUTRINO_E2E_NET once per test process and, for a
// real network, raises the timeouts.
func selectE2ENet(t *testing.T) {
	t.Helper()
	e2eNetOnce.Do(func() {
		switch v := os.Getenv("NEUTRINO_E2E_NET"); v {
		case "", "loopback":
		case "tor", "i2p":
			e2eNet = transport.Kind(v)
			e2eShort = 3 * time.Minute
			e2eLong = 10 * time.Minute
			e2eStart = 5 * time.Minute
			uiWait = e2eLong
		default:
			e2eNetErr = fmt.Errorf("NEUTRINO_E2E_NET=%q: want loopback, tor or i2p", v)
		}
	})
	if e2eNetErr != nil {
		t.Fatal(e2eNetErr)
	}
}

// e2eFastTimers shortens the periodic timers on both sides, the same
// values the desktop e2e scenarios use.
var e2eFastTimers = map[string]any{
	"active_interval":            "5s",
	"active_initial_delay":       "2s",
	"probe_retry_delay":          "2s",
	"knock_retry_delay":          "5s",
	"message_retry_delay":        "5s",
	"sibling_heartbeat_interval": "3s",
	"revoke_retry_limit":         "3m",
}

var (
	desktopBinOnce sync.Once
	desktopBin     string
	desktopBinErr  error
)

// buildDesktopAgent builds the desktop binary with the agent mode, once
// per test process.
func buildDesktopAgent(t *testing.T) string {
	t.Helper()
	desktopBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "nae2e-bin")
		if err != nil {
			desktopBinErr = err
			return
		}
		desktopBin = filepath.Join(dir, "neutrino")
		root, err := filepath.Abs("../../..")
		if err != nil {
			desktopBinErr = err
			return
		}
		cmd := exec.Command("go", "build", "-tags=neutrino_agent", "-o", desktopBin, "./cmd/")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			desktopBinErr = fmt.Errorf("building the desktop agent: %v\n%s", err, out)
		}
	})
	if desktopBinErr != nil {
		t.Fatal(desktopBinErr)
	}
	return desktopBin
}

// e2eRun is one scenario's directories: socket paths are limited to ~108
// bytes, hence os.MkdirTemp rather than t.TempDir.
type e2eRun struct {
	t       *testing.T
	dir     string
	loopDir string
	desks   []*desktopAgent
	// disrupted: the scenario stops, kills, wipes or quits a device, so
	// queues toward it and re-encryptions at the message TTL are
	// justified (disrupt).
	disrupted bool
}

// disrupt marks a scenario that stops, kills, wipes or quits a device:
// the end-of-scenario queue check (checkQueues) is skipped.
func (r *e2eRun) disrupt() { r.disrupted = true }

// checkQueues, at the end of a scenario where every device stayed
// connected, requires every delivery queue to empty, the clients'
// (pending.out) and the servers' toward connected members (roomDelivery),
// on the Android app and on every desktop, and no re-encryption at the
// message TTL in any debug log.
func (r *e2eRun) checkQueues(h *uiHarness) {
	// A backlog queued for a member before it connected goes out at the
	// server's next retry (20s delay, 5s cycle): the waits allow for it.
	deadline := time.Now().Add(e2eShort + 30*time.Second)
	for {
		pending, queued := 0, 0
		for _, room := range h.st.OpenRooms() {
			if room.Cli != nil {
				pending += room.Cli.PendingTotal()
			}
		}
		if h.st.Registry != nil {
			queued = h.st.Registry.QueuedForLive()
		}
		if pending == 0 && queued == 0 {
			break
		}
		if time.Now().After(deadline) {
			r.t.Errorf("android: delivery queues not empty at the end of the scenario: pending %d, server %d", pending, queued)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, d := range r.desks {
		select {
		case <-d.done:
			continue
		default:
		}
		deadline := time.Now().Add(e2eShort + 30*time.Second)
		for {
			var st deskState
			err := d.try(map[string]any{"cmd": "state"}, &st)
			if err == nil && st.Pending == 0 && st.ServerQueued == 0 {
				break
			}
			if time.Now().After(deadline) {
				r.t.Errorf("%s: delivery queues not empty at the end of the scenario: pending %d, server %d (err %v)", d.name, st.Pending, st.ServerQueued, err)
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	logs := map[string]string{"android": filepath.Join(r.dir, "android-debug.log")}
	for _, d := range r.desks {
		logs[d.name] = filepath.Join(d.dir, "debug.log")
	}
	for name, path := range logs {
		data, _ := os.ReadFile(path)
		if n := strings.Count(string(data), "unacknowledged messages past the TTL"); n > 0 {
			r.t.Errorf("%s: %d re-encryptions at the message TTL with every device connected", name, n)
		}
	}
}

func newE2ERun(t *testing.T) *e2eRun {
	t.Helper()
	selectE2ENet(t)
	dir, err := os.MkdirTemp("", "nae2e-")
	if err != nil {
		t.Fatal(err)
	}
	r := &e2eRun{t: t, dir: dir, loopDir: filepath.Join(dir, "loopback")}
	// The app's debug lines, kept with the directories of a failed run.
	if stop, err := client.SetDebugFile(filepath.Join(dir, "android-debug.log")); err == nil {
		t.Cleanup(stop)
	}
	transport.SetLoopbackDir(r.loopDir)
	if err := indoor.UseLoopback(r.loopDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, d := range r.desks {
			if t.Failed() {
				t.Logf("--- %s screen ---\n%s\n--- %s log ---\n%s", d.name, d.screenOrErr(), d.name, d.logTail())
			}
			d.kill()
		}
		if t.Failed() {
			t.Logf("directories kept in %s", r.dir)
			return
		}
		os.RemoveAll(r.dir)
	})
	return r
}

// ── Android side ────────────────────────────────────────────────────────────

// startAndroid opens an Android session, saves the network of the run
// (e2eNet) and the fast timers in its encrypted settings, and connects
// through the pre-connection page's button.
func (r *e2eRun) startAndroid() *uiHarness {
	r.t.Helper()
	return r.connectAndroid(newSessionHarness(r.t))
}

// connectAndroid does for an Android session already open in h what
// startAndroid does after opening it.
func (r *e2eRun) connectAndroid(h *uiHarness) *uiHarness {
	r.t.Helper()
	// A new session of the app: nothing asked in an earlier one carries
	// over, as after /quit.
	resetDevicePromptsFor(r.t)
	cfg := h.st.Config
	cfg.Net = string(e2eNet)
	data, _ := json.Marshal(e2eFastTimers)
	if err := json.Unmarshal(data, &cfg); err != nil {
		r.t.Fatal(err)
	}
	if err := netboot.SaveSettings(h.st, cfg); err != nil {
		r.t.Fatal(err)
	}
	if e2eNet == transport.KindTor {
		f, err := os.OpenFile(filepath.Join(r.dir, "android-tor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			r.t.Fatal(err)
		}
		tornode.SetAgentLog(f)
		r.t.Cleanup(func() { f.Close() })
	}
	// Registered after newUIHarness's, so it runs before the network is
	// cancelled: the pages are detached from the rooms still open, whose
	// reconnect loop would otherwise update them after this test ended,
	// on the next test's Fyne driver.
	r.t.Cleanup(func() {
		if !r.t.Failed() && !r.disrupted {
			r.checkQueues(h)
		}
		if r.t.Failed() {
			r.t.Logf("--- android contacts ---\n%s--- android screen ---\n%s--- android console ---\n%s", androidDevicesDump(h), h.screenDump(), strings.Join(h.st.ConsoleLines(), "\n"))
		}
		for _, room := range h.st.OpenRooms() {
			room.SetOnEvent(nil)
		}
	})
	androidConnect(h)
	return h
}

// androidDevicesDump describes, for every contact of the Android
// keystore, the state of its devices in the contact's graph and the
// addresses an invite would go to.
func androidDevicesDump(h *uiHarness) string {
	if h.st.KS == nil {
		return "no keystore open\n" // the identity was deleted, or never opened
	}
	var b strings.Builder
	for _, c := range h.st.KS.ContactsSnapshot() {
		n := h.st.KS.ContactDeviceCounts(c.IdentityPub)
		fmt.Fprintf(&b, "%s: root=%s devices=%d ready=%d contested=%d revoked=%d addrs=%d\n",
			c.Username, n.Root, n.Total, n.Ready, n.Contested, n.Revoked, len(h.st.KS.ContactAddresses(c.IdentityPub)))
	}
	return b.String()
}

// androidConnect enters the shell, as after the unlock, if not there
// yet, taps "Connect" on the connection page and waits until the local
// server is published.
func androidConnect(h *uiHarness) {
	h.t.Helper()
	if h.hasButton(i18n.T("android.console_title")) {
		onUI(func() { h.st.Nav.Replace(func() fyne.CanvasObject { return BuildPreConnect(h.app, h.st) }) })
	} else {
		onUI(func() { enterShell(h.app, h.st) })
	}
	prev := h.st.Registry
	h.tapExact(i18n.T("android.preconnect_button"))
	deadline := time.Now().Add(e2eStart)
	for h.st.MyAddr == "" || h.st.Registry == nil || h.st.Registry == prev {
		if time.Now().After(deadline) {
			h.t.Fatalf("android: network never ready; console %q", h.st.ConsoleLines())
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The Console is shown right after the publication: wait for it
	// before the test opens other pages.
	for {
		done := false
		onUI(func() { done = h.st.ConnectingPage == nil && h.st.ActiveTab() == "console" })
		if done {
			break
		}
		if time.Now().After(deadline) {
			h.t.Fatal("android: the Console never came back after the connection")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func androidURI(h *uiHarness) string {
	ks := h.st.KS
	return identityQRContent(ks)
}

// androidAddContact adds uri through the add-contact page and its
// confirmation dialogs.
func androidAddContact(h *uiHarness, uri, name string) {
	h.t.Helper()
	h.show(BuildAddContact)
	h.set(i18n.T("android.peer_uri_prompt"), uri)
	h.tap(i18n.T("android.add_contact"))
	h.tap(i18n.T("android.yes"))
	h.tap(i18n.T("android.ok"))
	if !consoleHas(h, name) {
		h.t.Fatalf("android: %s not added; console %q", name, h.st.ConsoleLines())
	}
	h.ui(func() { h.st.Nav.Pop() })
}

// androidWaitReady waits until a valid device of contact pub is known.
func androidWaitReady(h *uiHarness, pub []byte) {
	h.t.Helper()
	deadline := time.Now().Add(e2eLong)
	for {
		if _, ok := h.st.KS.GetContactByPub(pub); ok && len(h.st.KS.ContactAddresses(pub)) > 0 {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("android: contact never ready; console %q", h.st.ConsoleLines())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// androidWaitLine waits for a line of room from username matching text.
func androidWaitLine(h *uiHarness, room *chat.RoomState, username, text string) *chat.Line {
	h.t.Helper()
	deadline := time.Now().Add(e2eShort)
	for {
		for _, l := range room.SnapshotLines() {
			if !l.System && l.Username == username && l.Text == text {
				return l
			}
		}
		if time.Now().After(deadline) {
			var got []string
			for _, l := range room.SnapshotLines() {
				got = append(got, l.Username+": "+l.Text)
			}
			h.t.Fatalf("android: no line %s: %q in the room; lines %q", username, text, got)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ── desktop side ────────────────────────────────────────────────────────────

type desktopAgent struct {
	t    *testing.T
	name string
	dir  string
	cmd  *exec.Cmd
	done chan struct{}
	conn net.Conn
	rd   *bufio.Reader

	// interrupt answers a question that opened by itself in the middle
	// of a step, recognized on screen by the pattern interruptOn: it runs before any
	// key while the question is on screen, and a key the question took
	// is pressed again after it. Unset, such a key fails the test.
	interrupt    func(d *desktopAgent)
	interruptOn  string
	interrupting bool
}

type deskLine struct {
	Tab      string   `json:"tab"`
	Username string   `json:"username"`
	Text     string   `json:"text"`
	Sig      string   `json:"sig"`
	DevTag   string   `json:"dev_tag"`
	GSeq     uint64   `json:"gseq"`
	AckedBy  []string `json:"acked_by"`
}

type deskTab struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Lines int      `json:"lines"`
	Users []string `json:"users"`
}

type deskState struct {
	Tabs   []deskTab `json:"tabs"`
	Active string    `json:"active"`
	// Pending and ServerQueued: the delivery queues (checkQueues).
	Pending      int `json:"pending"`
	ServerQueued int `json:"server_queued"`
}

type deskContact struct {
	Username       string `json:"username"`
	ReadyDevices   int    `json:"ready_devices"`
	AllRevoked     bool   `json:"all_revoked"`
	RevokedDevices int    `json:"revoked_devices"`
	InDanger       bool   `json:"in_danger"`
}

func (r *e2eRun) startDesktop(name string) *desktopAgent {
	r.t.Helper()
	return r.startDesktopWith(name, nil)
}

// startDesktopWith is startDesktop with extra agent credentials, e.g. a
// restore from a backup (restore_from, restore_origin_net_password,
// username of the restored identity).
func (r *e2eRun) startDesktopWith(name string, extra map[string]any) *desktopAgent {
	r.t.Helper()
	bin := buildDesktopAgent(r.t)
	d := &desktopAgent{t: r.t, name: name, dir: filepath.Join(r.dir, name)}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		r.t.Fatal(err)
	}
	fields := map[string]any{
		"username":          name,
		"password_file":     "pf-" + name,
		"password_identity": "pi-" + name,
		"device_label":      name + "-device",
		"lang":              "en",
		"config":            e2eFastTimers,
	}
	for k, v := range extra {
		fields[k] = v
	}
	creds, _ := json.Marshal(fields)
	if err := os.WriteFile(filepath.Join(d.dir, "creds.json"), creds, 0o600); err != nil {
		r.t.Fatal(err)
	}
	logf, err := os.Create(filepath.Join(d.dir, "out.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	// The loopback directory carries the indoor sync on every network,
	// and the transport itself on loopback.
	args := []string{"agent", "--net", string(e2eNet), "--sock", "sock", "--creds", "creds.json", "--debug-file", "debug.log", "--loopback-dir", r.loopDir}
	if e2eNet == transport.KindTor {
		args = append(args, "--tor-log", "tor.log")
	}
	d.cmd = exec.Command(bin, args...)
	d.cmd.Dir = d.dir
	d.cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Join(d.dir, "cfg"), "HOME="+d.dir)
	d.cmd.Stdout, d.cmd.Stderr = logf, logf
	d.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	if err := d.cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	d.done = make(chan struct{})
	go func() { _ = d.cmd.Wait(); logf.Close(); close(d.done) }()
	r.desks = append(r.desks, d)

	deadline := time.Now().Add(e2eStart)
	for {
		conn, err := net.Dial("unix", filepath.Join(d.dir, "sock"))
		if err == nil {
			d.conn, d.rd = conn, bufio.NewReaderSize(conn, 1<<20)
			return d
		}
		select {
		case <-d.done:
			r.t.Fatalf("%s exited during startup:\n%s", name, d.logTail())
		default:
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%s: agent socket not ready: %v\n%s", name, err, d.logTail())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (d *desktopAgent) try(req map[string]any, out any) error {
	limit := e2eShort + 15*time.Second
	if s, ok := req["timeout"].(float64); ok {
		limit = time.Duration(s*float64(time.Second)) + 15*time.Second
	}
	_ = d.conn.SetDeadline(time.Now().Add(limit))
	data, _ := json.Marshal(req)
	if _, err := d.conn.Write(append(data, '\n')); err != nil {
		return err
	}
	reply, err := d.rd.ReadBytes('\n')
	if err != nil {
		return err
	}
	var status struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(reply, &status); err != nil {
		return fmt.Errorf("bad reply %q: %w", reply, err)
	}
	if !status.OK {
		return fmt.Errorf("%s: %s", d.name, status.Error)
	}
	if out != nil {
		return json.Unmarshal(reply, out)
	}
	return nil
}

func (d *desktopAgent) do(req map[string]any, out any) {
	d.t.Helper()
	if err := d.try(req, out); err != nil {
		d.t.Fatal(err)
	}
}

// input sends a key, text or text and Enter; a part dropped because a
// question opened on it is pressed again after interrupt answered it.
func (d *desktopAgent) input(req map[string]any) {
	d.t.Helper()
	interrupt := func() {
		d.interrupting = true
		defer func() { d.interrupting = false }()
		d.interrupt(d)
	}
	if d.interrupt != nil && !d.interrupting && regexp.MustCompile(d.interruptOn).MatchString(d.screenOrErr()) {
		interrupt()
	}
	for tries := 0; ; tries++ {
		var res struct {
			Dropped string `json:"dropped"`
		}
		d.do(req, &res)
		if res.Dropped == "" {
			return
		}
		if d.interrupt == nil || d.interrupting || tries == 3 {
			d.t.Fatalf("%s: %s dropped by a question that opened by itself:\n%s", d.name, res.Dropped, d.screenOrErr())
		}
		d.waitScreen(d.interruptOn, e2eShort)
		interrupt()
		if res.Dropped == "enter" {
			req = map[string]any{"cmd": "key", "key": "enter"}
		}
	}
}

func (d *desktopAgent) send(text string) {
	d.t.Helper()
	d.closeConfirmedPopups()
	d.input(map[string]any{"cmd": "send", "text": text})
}

// typeText types text without Enter.
func (d *desktopAgent) typeText(text string) {
	d.t.Helper()
	d.input(map[string]any{"cmd": "type", "text": text})
}

// answer picks, with its letter, the option of the question on screen
// whose label starts with label.
func (d *desktopAgent) answer(label string) {
	d.t.Helper()
	d.typeText(d.waitScreen(`\((\S)\)\s+`+regexp.QuoteMeta(label), e2eShort)[1])
}

func (d *desktopAgent) key(k string) {
	d.t.Helper()
	d.input(map[string]any{"cmd": "key", "key": k})
}

func (d *desktopAgent) state() deskState {
	d.t.Helper()
	var s deskState
	d.do(map[string]any{"cmd": "state"}, &s)
	return s
}

func (d *desktopAgent) uri() string {
	d.t.Helper()
	var r struct {
		URI string `json:"uri"`
	}
	d.do(map[string]any{"cmd": "uri"}, &r)
	return r.URI
}

func (d *desktopAgent) contacts() []deskContact {
	d.t.Helper()
	var r struct {
		Contacts []deskContact `json:"contacts"`
	}
	d.do(map[string]any{"cmd": "contacts"}, &r)
	return r.Contacts
}

func (d *desktopAgent) lineCount(tab string) int {
	d.t.Helper()
	for _, t := range d.state().Tabs {
		if t.Name == tab {
			return t.Lines
		}
	}
	return 0
}

func (d *desktopAgent) wait(tab, pattern string, from int, timeout time.Duration) deskLine {
	d.t.Helper()
	var r struct {
		Line deskLine `json:"line"`
	}
	if err := d.try(map[string]any{"cmd": "wait", "tab": tab, "pattern": pattern, "from": from, "timeout": timeout.Seconds()}, &r); err != nil {
		d.t.Fatalf("%v\n--- screen of %s ---\n%s", err, d.name, d.screenOrErr())
	}
	return r.Line
}

func (d *desktopAgent) screenOrErr() string {
	var r struct {
		Screen string `json:"screen"`
	}
	if err := d.try(map[string]any{"cmd": "screen"}, &r); err != nil {
		return "(screen unavailable: " + err.Error() + ")"
	}
	return r.Screen
}

func (d *desktopAgent) waitScreen(pattern string, timeout time.Duration) []string {
	d.t.Helper()
	re := regexp.MustCompile(pattern)
	deadline := time.Now().Add(timeout)
	for {
		s := d.screenOrErr()
		if sub := re.FindStringSubmatch(s); sub != nil {
			return sub
		}
		d.closeConfirmedPopups()
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: timeout waiting for screen %q\n--- screen ---\n%s", d.name, pattern, s)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// addContact runs /cnt-add with the default answers, as the desktop
// e2e AddContact helper.
func (d *desktopAgent) addContact(uri, name string) {
	d.t.Helper()
	from := d.lineCount("Console")
	d.send("/cnt-add " + uri)
	d.waitScreen(`Save this contact\? \[Y/n\]`, e2eShort)
	d.key("enter")
	d.waitScreen(`Local name \[default: `+regexp.QuoteMeta(name)+`\]`, e2eShort)
	d.key("enter")
	d.wait("Console", `contact added: `+regexp.QuoteMeta(name), from, e2eShort)
}

func (d *desktopAgent) waitReady(name string) {
	d.t.Helper()
	deadline := time.Now().Add(e2eLong)
	for {
		for _, c := range d.contacts() {
			if c.Username == name && c.ReadyDevices > 0 {
				return
			}
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: contact %s never ready", d.name, name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// focus switches the active tab to name by pressing Tab.
func (d *desktopAgent) focus(name string) {
	d.t.Helper()
	s := d.state()
	for range s.Tabs {
		if s.Active == name {
			return
		}
		d.key("tab")
		s = d.state()
	}
	if s.Active != name {
		d.t.Fatalf("%s: no tab %q (tabs: %+v)", d.name, name, s.Tabs)
	}
}

// waitUsers waits until the tab room lists every user in users.
func (d *desktopAgent) waitUsers(room string, users []string, timeout time.Duration) {
	d.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, t := range d.state().Tabs {
			if t.Name != room {
				continue
			}
			all := true
			for _, u := range users {
				found := false
				for _, got := range t.Users {
					if got == u {
						found = true
					}
				}
				all = all && found
			}
			if all {
				return
			}
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: room %s never listed %v (tabs: %+v)", d.name, room, users, d.state().Tabs)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (d *desktopAgent) kill() {
	if d.cmd != nil && d.cmd.Process != nil {
		_ = syscall.Kill(-d.cmd.Process.Pid, syscall.SIGKILL)
		<-d.done
	}
}

func (d *desktopAgent) logTail() string {
	data, _ := os.ReadFile(filepath.Join(d.dir, "out.log"))
	if len(data) > 4000 {
		data = data[len(data)-4000:]
	}
	return string(data)
}

// ── scenarios ───────────────────────────────────────────────────────────────

// pairAndroidDesktop makes the Android identity and the desktop mutual
// contacts and waits until each knows a valid device of the other.
func pairAndroidDesktop(t *testing.T, h *uiHarness, d *desktopAgent) []byte {
	t.Helper()
	deskURI := d.uri()
	_, deskPub, _, _, _, err := parsePeerURI(deskURI)
	if err != nil {
		t.Fatalf("desktop URI %q: %v", deskURI, err)
	}
	androidAddContact(h, deskURI, d.name)
	d.addContact(androidURI(h), h.st.KS.Username)
	androidWaitReady(h, deskPub)
	d.waitReady(h.st.KS.Username)
	t.Logf("android contacts after pairing with %s:\n%s", d.name, androidDevicesDump(h))
	return deskPub
}

// desktopHostsRoom has the desktop invite the Android identity, accepts on
// the Android invite dialog and waits until both are in the room.
func desktopHostsRoom(t *testing.T, alice *uiHarness, bob *desktopAgent) *chat.RoomState {
	t.Helper()
	bob.send("/grp-invite alice")
	alice.waitButton(i18n.T("android.accept"))
	alice.tap(i18n.T("android.accept"))

	var room *chat.RoomState
	deadline := time.Now().Add(e2eLong)
	for room == nil {
		if rooms := alice.st.OpenRooms(); len(rooms) > 0 {
			room = rooms[0]
		} else if time.Now().After(deadline) {
			t.Fatalf("android: no room after accepting; console %q", alice.st.ConsoleLines())
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	bob.waitUsers(room.GroupID, []string{"alice", "bob"}, e2eLong)
	// The Android side too must list the desktop as connected: on a real
	// network its own connection to the room may still be (re)connecting.
	androidWaitOnline(t, room, 2)
	return room
}

// androidWaitOnline waits until room lists at least n connected members,
// ourselves included, each with its device recognized: the member frame
// follows user_joined, and on a slow network it may still be on its way.
func androidWaitOnline(t *testing.T, room *chat.RoomState, n int) {
	t.Helper()
	deadline := time.Now().Add(e2eLong)
	ready := func() bool {
		users := room.OnlineSnapshot()
		if len(users) < n {
			return false
		}
		for _, u := range users {
			if u != room.MyKey && !room.MemberDeviceKnown(u) {
				return false
			}
		}
		return true
	}
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("android: room %s lists %d connected members, want %d with their device recognized", room.GroupID, len(room.OnlineSnapshot()), n)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestE2EAndroidDesktopPairRoomChat pairs Android and desktop, then chats in
// a room hosted by the desktop: messages both ways with room sequence,
// valid signature and device tag, and the desktop acknowledges the Android
// message.
func TestE2EAndroidDesktopPairRoomChat(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)

	room := desktopHostsRoom(t, alice, bob)

	// desktop → Android
	bob.focus(room.GroupID)
	bob.send("hello alice")
	got := androidWaitLine(alice, room, "bob", "hello alice")
	if got.GSeq == 0 {
		t.Error("android: received line without a room sequence number")
	}
	androidWaitValid(alice, room, "bob", "hello alice")

	// Android → desktop, from the room page's message field.
	from := bob.lineCount(room.GroupID)
	alice.ui(func() {
		alice.st.NavigateTab(room.GroupID)
		alice.st.Nav.Replace(func() fyneObj { return BuildRoomTab(alice.app, alice.st, room) })
	})
	settle()
	alice.set(i18n.T("android.room_tab_input_placeholder"), "hello bob")
	alice.tap(i18n.T("android.room_tab_send"))
	line := bob.wait(room.GroupID, `^alice: hello bob$`, from, e2eShort)
	if line.Sig != "ok" {
		t.Errorf("desktop received the Android message with sig %q, want ok", line.Sig)
	}
	if line.DevTag == "" {
		t.Error("desktop received the Android message without the sender's device tag")
	}

	// The desktop confirms reception: the Android own line is acked by bob.
	deadline := time.Now().Add(e2eShort)
	for {
		acked := false
		for _, l := range room.SnapshotLines() {
			if l.Text == "hello bob" && len(l.AckedBy) > 0 {
				acked = true
			}
		}
		if acked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("android: own message never acknowledged by the desktop")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// tapContactCheck selects the contact row whose label contains name on
// the Contacts page (the check icon left of the row).
func tapContactCheck(h *uiHarness, name string) {
	h.t.Helper()
	var check *tappableIcon
	h.ui(func() {
		objs := h.objectsOnUI()
		// The row is a Border container: its centre (the label) comes
		// before the left part (check icon and dots) in the object list.
		for i, o := range objs {
			if lt, ok := labelOf(o); ok && strings.Contains(flat(lt), name) {
				for _, next := range objs[i+1:] {
					if ic, ok := next.(*tappableIcon); ok && ic.icon.Resource != nil && ic.icon.Resource.Name() == theme.CheckButtonIcon().Name() {
						check = ic
						return
					}
				}
			}
		}
	})
	if check == nil {
		h.t.Fatalf("no contact row %q with a check icon; labels %q", name, h.texts())
	}
	h.tapObj(check)
}

// TestE2EAndroidHostsRoomForDesktop has Android invite the desktop from the
// Contacts page and host the room, then exchanges a message each way.
func TestE2EAndroidHostsRoomForDesktop(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)

	alice.ui(func() {
		alice.st.NavigateTab("contacts")
		alice.st.Nav.Replace(func() fyneObj { return BuildContacts(alice.app, alice.st) })
	})
	settle()
	tapContactCheck(alice, "bob")
	alice.tap(fmt.Sprintf(i18n.T("android.invite_selected_n"), 1))

	sub := bob.waitScreen(`alice invites you to group (\w+)`, e2eLong)
	room := sub[1]
	bob.answer("Accept")
	bob.waitUsers(room, []string{"alice", "bob"}, e2eLong)
	rs := alice.st.RoomByGroupID(room)
	if rs == nil {
		t.Fatalf("android: hosted room %s not registered", room)
	}

	from := bob.lineCount(room)
	alice.set(i18n.T("android.room_tab_input_placeholder"), "from the host")
	alice.tap(i18n.T("android.room_tab_send"))
	line := bob.wait(room, `^alice: from the host$`, from, e2eShort)
	if line.Sig != "ok" || line.DevTag == "" {
		t.Errorf("desktop received the host message with sig %q dev %q, want ok and a device tag", line.Sig, line.DevTag)
	}

	bob.focus(room)
	bob.send("to the host")
	androidWaitLine(alice, rs, "bob", "to the host")
}

func randomData(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return data
}

// TestE2EFileTransferAndroidDesktop sends a file from Android to the desktop
// and one back, accepted and saved on each side, with identical content.
func TestE2EFileTransferAndroidDesktop(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	room := desktopHostsRoom(t, alice, bob)

	origOpen, origSave := pickFileToOpen, pickFileToSave
	t.Cleanup(func() { pickFileToOpen, pickFileToSave = origOpen, origSave })

	// Android → desktop: the picker hands over the file, recipients
	// confirmed, "slow" preset.
	sent := randomData(t, 300<<10)
	pickFileToOpen = func(cb func(fyne.URIReadCloser, error), _ fyne.Window) {
		cb(memFile{bytes.NewReader(sent), storage.NewFileURI("/sdcard/from-android.bin")}, nil)
	}
	alice.ui(func() { startSendFileFlow(alice.st, room) })
	alice.tap(i18n.T("android.continue"))
	alice.tap(i18n.T("android.send_file_preset_slow"))

	bob.waitScreen(`(?s)INCOMING FILE.*from:\s+alice.*name:\s+from-android\.bin`, e2eLong)
	bob.answer("Accept")
	bob.waitScreen(`File received: from-android\.bin from alice, .*Save it or cancel it\?`, e2eLong)
	bob.answer("Save")
	bob.waitScreen(`name of the received file, editable`, e2eShort)
	bob.key("enter")
	bob.waitScreen(`save "from-android\.bin" in, `, e2eShort)
	bob.key("enter")
	path := filepath.Join(bob.dir, "from-android.bin")
	bob.wait("*", `file saved: `+regexp.QuoteMeta(path), 0, e2eLong)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(sent) {
		t.Fatal("desktop: received file differs from the one Android sent")
	}

	// desktop → Android: the save picker receives the file.
	back := randomData(t, 300<<10)
	if err := os.WriteFile(filepath.Join(bob.dir, "from-desktop.bin"), back, 0o600); err != nil {
		t.Fatal(err)
	}
	saved := memSave{buf: &bytes.Buffer{}, uri: storage.NewFileURI("/sdcard/from-desktop.bin"), done: make(chan struct{})}
	savedName := make(chan string, 1)
	pickFileToSave = func(fileName string, cb func(fyne.URIWriteCloser, error), _ fyne.Window) {
		savedName <- fileName
		go cb(saved, nil)
	}
	bob.focus(room.GroupID)
	bob.send("/grp-file-send")
	bob.waitScreen(`choose file to send, `, e2eShort)
	bob.do(map[string]any{"cmd": "type", "text": "from-desktop.bin"}, nil)
	bob.key("enter")
	sub := bob.waitScreen(`recipients, Space deselects|sending speed`, e2eShort)
	if sub[0] != "sending speed" {
		bob.key("enter")
		bob.waitScreen(`sending speed`, e2eShort)
	}
	bob.key("enter")

	alice.waitButton(i18n.T("android.accept"))
	alice.tap(i18n.T("android.accept"))
	alice.waitButton(i18n.T("tui.recv_file_save"))
	alice.tap(i18n.T("tui.recv_file_save"))
	select {
	case <-saved.done:
	case <-time.After(e2eLong):
		t.Fatalf("android: received file never saved; console %q", alice.st.ConsoleLines())
	}
	if name := <-savedName; name != "from-desktop.bin" {
		t.Errorf("android: save picker proposed %q, want from-desktop.bin", name)
	}
	if sha256.Sum256(saved.buf.Bytes()) != sha256.Sum256(back) {
		t.Fatal("android: received file differs from the one the desktop sent")
	}
}

// androidWaitValid waits until the line from username with text has a
// valid content signature (it may arrive pending and be verified once the
// sender's device is known).
func androidWaitValid(h *uiHarness, room *chat.RoomState, username, text string) {
	h.t.Helper()
	androidWaitLine(h, room, username, text)
	deadline := time.Now().Add(e2eShort)
	for {
		for _, l := range room.SnapshotLines() {
			if l.Username == username && l.Text == text && l.SigStatus == chat.SigValid {
				return
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("android: line %s: %q never got a valid signature", username, text)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitSigned waits for a line matching pattern with a valid signature and
// the sender's device tag.
func (d *desktopAgent) waitSigned(tab, pattern string, from int) deskLine {
	d.t.Helper()
	deadline := time.Now().Add(e2eShort)
	for {
		l := d.wait(tab, pattern, from, e2eShort)
		if l.Sig == "ok" && l.DevTag != "" {
			return l
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: line %q has sig %q dev %q, want ok and a device tag", d.name, pattern, l.Sig, l.DevTag)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// pairDesktops makes two desktop instances mutual contacts.
func pairDesktops(a, b *desktopAgent) {
	a.t.Helper()
	a.addContact(b.uri(), b.name)
	b.addContact(a.uri(), a.name)
	a.waitReady(b.name)
	b.waitReady(a.name)
}

// TestE2EThreeMembersAndroidIntroduced: the desktop host invites the
// Android identity and a second desktop that are not contacts of each
// other; they meet in the room as introduced members (ephemeral key
// exchange) and their messages must still carry valid signatures.
func TestE2EThreeMembersAndroidIntroduced(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	carol := r.startDesktop("carol")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	pairDesktops(bob, carol)

	bob.send("/grp-invite alice carol")
	alice.waitButton(i18n.T("android.accept"))
	alice.tap(i18n.T("android.accept"))
	sub := carol.waitScreen(`bob invites you to group (\w+)`, e2eLong)
	carol.answer("Accept")
	room := sub[1]
	for _, d := range []*desktopAgent{bob, carol} {
		d.waitUsers(room, []string{"alice", "bob", "carol"}, e2eLong)
	}
	// The desktops can see alice join before the app has registered the
	// room and seen carol in it.
	var rs *chat.RoomState
	deadline := time.Now().Add(e2eLong)
	for {
		rs = alice.st.RoomByGroupID(room)
		var carolKey shared.HexKey
		if rs != nil {
			for _, mem := range rs.MembersSnapshot() {
				if mem.Username == "carol" {
					carolKey = chat.MemberKey(mem)
				}
			}
		}
		if carolKey != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: room %s not registered (%v) or carol not in it", room, rs != nil)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Android → both desktops.
	fromBob, fromCarol := bob.lineCount(room), carol.lineCount(room)
	alice.set(i18n.T("android.room_tab_input_placeholder"), "hi all")
	alice.tap(i18n.T("android.room_tab_send"))
	for _, c := range []struct {
		d    *desktopAgent
		from int
	}{{bob, fromBob}, {carol, fromCarol}} {
		c.d.waitSigned(room, `^alice: hi all$`, c.from)
	}

	// Each desktop → Android, the introduced one included.
	for _, d := range []*desktopAgent{bob, carol} {
		d.focus(room)
		d.send("hi alice from " + d.name)
		androidWaitValid(alice, rs, d.name, "hi alice from "+d.name)
	}
}

// TestE2EAndroidQuitAndRelogin: /quit on Android, a new login on the same
// keystore and a new room with the desktop: contacts and their valid
// devices survive the restart, signatures stay valid.
func TestE2EAndroidQuitAndRelogin(t *testing.T) {
	r := newE2ERun(t)
	r.disrupt()
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	deskPub := pairAndroidDesktop(t, alice, bob)
	first := desktopHostsRoom(t, alice, bob)
	bob.focus(first.GroupID)
	bob.send("before quit")
	androidWaitValid(alice, first, "bob", "before quit")

	alice.ui(func() { doQuit(alice.app, alice.st) })
	alice.waitText(i18n.T("android.unlock_title"))
	if len(alice.st.OpenRooms()) != 0 {
		t.Fatal("android: rooms still open after /quit")
	}
	if lines := alice.st.ConsoleLines(); len(lines) != 0 {
		t.Fatalf("android: %d Console lines of the previous session still held after /quit", len(lines))
	}
	exitRoom(bob, first.GroupID)

	alice.set(i18n.T("android.password_file_prompt"), "file-pwd-1")
	alice.set(i18n.T("android.password_identity_prompt"), "id-pwd-1")
	alice.tap(i18n.T("android.unlock"))
	alice.waitText(i18n.T("tui.conn_title"))
	if _, ok := alice.st.KS.GetContactByPub(deskPub); !ok || len(alice.st.KS.ContactAddresses(deskPub)) == 0 {
		t.Fatal("android: the desktop contact or its valid device did not survive the restart")
	}
	alice.ui(func() { alice.st.Nav.Pop() })
	androidConnect(alice)

	second := desktopHostsRoom(t, alice, bob)
	bob.focus(second.GroupID)
	bob.send("after relogin")
	androidWaitValid(alice, second, "bob", "after relogin")

	from := bob.lineCount(second.GroupID)
	alice.set(i18n.T("android.room_tab_input_placeholder"), "back again")
	alice.tap(i18n.T("android.room_tab_send"))
	bob.waitSigned(second.GroupID, `^alice: back again$`, from)
}

// TestE2EAndroidDisconnectConnect: /net-disconnect on Android closes the
// rooms and stops the network, network actions are refused, and a new
// connection from the connection page opens a working room again.
func TestE2EAndroidDisconnectConnect(t *testing.T) {
	r := newE2ERun(t)
	bob := r.startDesktop("bob")
	alice := r.startAndroid()
	pairAndroidDesktop(t, alice, bob)
	first := desktopHostsRoom(t, alice, bob)
	bob.focus(first.GroupID)
	bob.send("before disconnecting")
	androidWaitValid(alice, first, "bob", "before disconnecting")

	alice.ui(func() { dispatchGlobalCommand(alice.app, alice.st, "/net-disconnect") })
	deadline := time.Now().Add(e2eShort)
	for alice.st.Connected() || len(alice.st.OpenRooms()) != 0 || alice.st.Transport != nil {
		if time.Now().After(deadline) {
			t.Fatal("android: /net-disconnect left the network or a room running")
		}
		time.Sleep(50 * time.Millisecond)
	}
	waitConsoleLine(t, alice, i18n.T("tui.net_disconnected"))
	alice.ui(func() { dispatchGlobalCommand(alice.app, alice.st, "/cnt-active") })
	waitConsoleLine(t, alice, i18n.T("tui.err_not_connected"))
	exitRoom(bob, first.GroupID)

	androidConnect(alice)
	second := desktopHostsRoom(t, alice, bob)
	bob.focus(second.GroupID)
	bob.send("after connecting again")
	androidWaitValid(alice, second, "bob", "after connecting again")
}

// waitConsoleLine waits for a Console line containing text.
func waitConsoleLine(t *testing.T, h *uiHarness, text string) {
	t.Helper()
	deadline := time.Now().Add(e2eShort)
	for {
		for _, l := range h.st.ConsoleLines() {
			if strings.Contains(l, text) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("android: Console never showed %q: %q", text, h.st.ConsoleLines())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// exitRoom closes a desktop room tab with /grp-exit.
func exitRoom(d *desktopAgent, room string) {
	d.t.Helper()
	d.focus(room)
	d.send("/grp-exit")
	deadline := time.Now().Add(e2eShort)
	for {
		open := false
		for _, tb := range d.state().Tabs {
			if tb.Name == room {
				open = true
			}
		}
		if !open {
			return
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%s still has the room tab %s after /grp-exit", d.name, room)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// confirmedPopup matches a desktop pop-up reporting a device
// confirmation, which may open at any moment once the device or a
// sibling is confirmed; okChoice is its Ok button.
var (
	confirmedPopup = regexp.MustCompile(`│[^\n]*(This device was confirmed|confirmed with its code|confirmed in your device network|is valid on your other devices)`)
	okChoice       = regexp.MustCompile(`\((\S)\)\s+Ok\b`)
)

// closeConfirmedPopups closes the device confirmation pop-ups on d's
// screen, before a command (send) and while waiting for a screen they
// may cover (waitScreen).
func (d *desktopAgent) closeConfirmedPopups() {
	for range 50 {
		s := d.screenOrErr()
		if !confirmedPopup.MatchString(s) {
			return
		}
		m := okChoice.FindStringSubmatch(s)
		if m == nil {
			// The keyboard is blocked for a moment when a pop-up opens.
			time.Sleep(200 * time.Millisecond)
			continue
		}
		d.input(map[string]any{"cmd": "type", "text": m[1]})
		time.Sleep(300 * time.Millisecond)
	}
}

// screenDump describes what is on screen: whether a dialog is open over
// the page, then the labels and the button texts of the topmost layer.
func (h *uiHarness) screenDump() string {
	var b strings.Builder
	onUI(func() {
		fmt.Fprintf(&b, "dialog open: %v\n", h.win.Canvas().Overlays().Top() != nil)
		for _, o := range h.objectsOnUI() {
			if bt, _, ok := buttonOf(o); ok {
				fmt.Fprintf(&b, "[button] %s (disabled %v)\n", flat(bt.Text), bt.Disabled())
			} else if lt, ok := labelOf(o); ok && lt != "" {
				fmt.Fprintf(&b, "%s\n", flat(lt))
			}
		}
	})
	return b.String()
}
