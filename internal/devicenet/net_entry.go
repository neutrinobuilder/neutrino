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
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
)

// Entry of a device E into the network of a member A, over the device
// channel. E shows its network card (/net-show-card) and, while it is on
// screen, admits one session from a device it does not know; A reads the
// card (/net-add-device) and connects to E:
//
//	A → E  net_entry:         A's own entry, challenge sealed to E
//	E → A  net_entry_reply:   challenge sealed to A
//	A → E  net_entry_checked: E's code typed on A matched (or not)
//	E → A  net_entry_checked: A's code typed on E matched (or not)
//	A → E  net_entry_done:    A's sibling list, E admitted and endorsed
//	E → A  net_entry_done_ack
//
// A admits E only once both codes matched; E takes A's network only from
// the A whose code matched (keystore.UnlockedSlot.JoinNetwork).

const (
	msgNetEntry        = "net_entry"
	msgNetEntryReply   = "net_entry_reply"
	msgNetEntryChecked = "net_entry_checked"
	msgNetEntryDone    = "net_entry_done"
	msgNetEntryDoneAck = "net_entry_done_ack"
)

// netEntryMsg is a frame of an entry session.
type netEntryMsg struct {
	Type     string                  `json:"type"`
	Siblings []keystore.SiblingEntry `json:"siblings,omitempty"`
	Sealed   string                  `json:"sealed,omitempty"`
	OK       bool                    `json:"ok,omitempty"`
}

// netEntrySessionTime bounds an entry session: both codes are typed by
// hand within a challenge's lifetime.
var netEntrySessionTime = time.Duration(keymodel.ChallengeLifetime)*time.Second + time.Minute

// NetworkCardScheme prefixes the text form of a network card.
const NetworkCardScheme = "nu-net://"

// NetworkCard is what a device shows to enter another network: its own
// sibling entry and the address of its device channel.
type NetworkCard struct {
	Entry   keystore.SiblingEntry `json:"entry"`
	Address string                `json:"address"`
}

// NetworkCardURI is the text form of c, shown as an animated QR, copied
// or saved as a TXT file.
func NetworkCardURI(c NetworkCard) string {
	raw, _ := json.Marshal(c)
	return NetworkCardScheme + base64.RawURLEncoding.EncodeToString(raw)
}

// ParseNetworkCardURI parses the text form of a network card, spaces and
// line breaks ignored.
func ParseNetworkCardURI(s string) (NetworkCard, error) {
	s = strings.Join(strings.Fields(s), "")
	if !strings.HasPrefix(s, NetworkCardScheme) {
		return NetworkCard{}, errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, NetworkCardScheme))
	if err != nil {
		return NetworkCard{}, errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	var c NetworkCard
	if json.Unmarshal(raw, &c) != nil || len(c.Entry.DeviceID) == 0 {
		return NetworkCard{}, errors.New(i18n.T("keystore.err_net_card_invalid"))
	}
	return c, nil
}

// NetworkCard returns this device's network card;
// keystore.ErrNetEntrySiblings when it has siblings.
func (dc *Channel) NetworkCard() (NetworkCard, error) {
	e, err := dc.Session.NetworkCardEntry()
	if err != nil {
		return NetworkCard{}, err
	}
	return NetworkCard{Entry: e, Address: dc.AddressFromPub(ed25519.PublicKey(e.Device.Sign.Ed))}, nil
}

// ErrEntryNotConfirmed: a code was not typed or did not match, on either
// device.
var ErrEntryNotConfirmed = errors.New("devicenet: entry not confirmed")

// entryWindow is the open network card of this device: one entry session
// at a time.
type entryWindow struct {
	prompts IndoorPrompts
	done    func(label string, err error)
	busy    bool
}

// entryState holds the open network card, nil when closed.
type entryState struct {
	mu  sync.Mutex
	win *entryWindow
}

// OpenEntry opens this device's network card: until close, one device
// not in its network may connect to admit it, with p for the codes;
// done runs at the end of that session, with the name of the network's
// device and nil once this device is in its network.
func (dc *Channel) OpenEntry(p IndoorPrompts, done func(label string, err error)) (close func()) {
	w := &entryWindow{prompts: p, done: done}
	dc.entry.mu.Lock()
	dc.entry.win = w
	dc.entry.mu.Unlock()
	return func() {
		dc.entry.mu.Lock()
		if dc.entry.win == w {
			dc.entry.win = nil
		}
		dc.entry.mu.Unlock()
	}
}

// claimEntry takes the open network card for one session; nil when none
// is open or a session is already running.
func (dc *Channel) claimEntry() *entryWindow {
	dc.entry.mu.Lock()
	defer dc.entry.mu.Unlock()
	w := dc.entry.win
	if w == nil || w.busy {
		return nil
	}
	w.busy = true
	return w
}

// releaseEntry frees w for another session, when still open.
func (dc *Channel) releaseEntry(w *entryWindow) {
	dc.entry.mu.Lock()
	w.busy = false
	dc.entry.mu.Unlock()
}

// admitUnknown is the admit function of the channel's handshake: a
// device not in the sibling list only while the network card is open and
// free.
func (dc *Channel) admitUnknown(devchan.Peer) bool {
	dc.entry.mu.Lock()
	defer dc.entry.mu.Unlock()
	return dc.entry.win != nil && !dc.entry.win.busy
}

// serveEntry runs the entering side of an entry session whose first
// frame is raw, from a device not in the sibling list.
func (dc *Channel) serveEntry(sess *devchan.Session, raw []byte) {
	w := dc.claimEntry()
	if w == nil {
		return
	}
	label, err, final := dc.runEntry(sess, raw, w.prompts)
	if !final {
		dc.releaseEntry(w)
		client.Dbg("device channel: entry session: %v", err)
		return
	}
	dc.entry.mu.Lock()
	if dc.entry.win == w {
		dc.entry.win = nil
	}
	dc.entry.mu.Unlock()
	if err == nil {
		dc.Saved()
		dc.Wake()
	}
	if w.done != nil {
		w.done(label, err)
	}
}

// runEntry is serveEntry's session; final is false when the frame was
// not an entry request worth ending the window for.
func (dc *Channel) runEntry(sess *devchan.Session, raw []byte, p IndoorPrompts) (label string, err error, final bool) {
	var m netEntryMsg
	if json.Unmarshal(raw, &m) != nil || m.Type != msgNetEntry || len(m.Siblings) != 1 || m.Sealed == "" {
		return "", errors.New("not an entry request"), false
	}
	host := m.Siblings[0]
	label = host.Label
	if !bytes.Equal(host.DeviceID, sess.PeerID()) || !samePeer(keystore.PeerOf(host), sess.Peer()) {
		return label, errors.New("entry request: keys differ from the session's"), false
	}
	code, err := dc.Session.ConfirmationCode(m.Sealed)
	if err != nil {
		return label, err, false
	}
	sealed, err := dc.Session.StartHostCheck(host)
	if err != nil {
		return label, err, false
	}
	_ = sess.SetDeadline(time.Now().Add(netEntrySessionTime))
	if err := sendJSON(sess, netEntryMsg{Type: msgNetEntryReply, Sealed: sealed}); err != nil {
		return label, err, false
	}
	if p.ShowCode != nil {
		p.ShowCode(code)
	}
	ok := askUntil(p, label, func(c string) error { return dc.Session.CheckHostCode(host, c) })
	var theirs netEntryMsg
	if err := recvJSON(sess, &theirs); err != nil || theirs.Type != msgNetEntryChecked {
		return label, ErrEntryNotConfirmed, true
	}
	if err := sendJSON(sess, netEntryMsg{Type: msgNetEntryChecked, OK: ok}); err != nil || !ok || !theirs.OK {
		return label, ErrEntryNotConfirmed, true
	}
	var done netEntryMsg
	if err := recvJSON(sess, &done); err != nil || done.Type != msgNetEntryDone {
		return label, ErrEntryNotConfirmed, true
	}
	if err := dc.Session.JoinNetwork(dc.KsPath, host, done.Siblings); err != nil {
		return label, err, true
	}
	_ = sendJSON(sess, netEntryMsg{Type: msgNetEntryDoneAck, OK: true})
	return label, nil, true
}

// AddDevice admits into this device's network the device of card: it
// connects to the card's address, sends the challenge whose code that
// device shows, shows the code of this device from the challenge it gets
// back, and once both codes matched endorses the device with this
// device's network key opened with password and sends it the network.
// Returns the device's name.
func (dc *Channel) AddDevice(ctx context.Context, card NetworkCard, password string, p IndoorPrompts) (string, error) {
	e := card.Entry
	label := e.Label
	if err := dc.Session.CheckNetPassword(password); err != nil {
		return label, err
	}
	addr := dc.AddressFromPub(ed25519.PublicKey(e.Device.Sign.Ed))
	if addr == "" || addr != card.Address {
		return label, errors.New(i18n.T("devices.err_net_card_address"))
	}
	sealedE, err := dc.Session.StartNetworkEntry(e)
	if err != nil {
		return label, err
	}
	self, ok := dc.self()
	if !ok {
		return label, errNoDeviceAddress
	}
	own, err := dc.Session.NetworkCardEntryAny()
	if err != nil {
		return label, err
	}
	sess, closeConn, err := dc.dialEntry(ctx, self, e, addr)
	if err != nil {
		return label, err
	}
	defer closeConn()
	_ = sess.SetDeadline(time.Now().Add(netEntrySessionTime))
	if err := sendJSON(sess, netEntryMsg{Type: msgNetEntry, Siblings: []keystore.SiblingEntry{own}, Sealed: sealedE}); err != nil {
		return label, err
	}
	var reply netEntryMsg
	if err := recvJSON(sess, &reply); err != nil || reply.Type != msgNetEntryReply {
		return label, errors.New(i18n.T("tui.err_confirm_unreachable"))
	}
	code, err := dc.Session.ConfirmationCode(reply.Sealed)
	if err != nil {
		return label, err
	}
	if p.ShowCode != nil {
		p.ShowCode(code)
	}
	ok = askUntil(p, label, func(c string) error { return dc.Session.CheckNetworkEntryCode(e, c) })
	if err := sendJSON(sess, netEntryMsg{Type: msgNetEntryChecked, OK: ok}); err != nil {
		return label, err
	}
	var theirs netEntryMsg
	if err := recvJSON(sess, &theirs); err != nil || theirs.Type != msgNetEntryChecked || !ok || !theirs.OK {
		return label, ErrEntryNotConfirmed
	}
	if err := dc.Session.AdmitNetworkEntry(dc.KsPath, password, e); err != nil {
		return label, err
	}
	dc.Saved()
	entries, _, err := dc.Session.SiblingSyncEntries()
	if err != nil {
		return label, err
	}
	if err := sendJSON(sess, netEntryMsg{Type: msgNetEntryDone, Siblings: entries}); err != nil {
		return label, err
	}
	var ack netEntryMsg
	if err := recvJSON(sess, &ack); err != nil || ack.Type != msgNetEntryDoneAck {
		client.Dbg("device channel: entry of %x: no acknowledgement: %v", e.DeviceID, err)
	}
	dc.Wake()
	return label, nil
}

// NetEntryOutcomeLine is the Console line ending an entry session of the
// device named label, on the device that entered (entering) or on the one
// that admitted it; confirm names the confirmation of a device as the
// interface shows it. failed reports an entry not done.
func NetEntryOutcomeLine(label string, err error, entering bool, confirm string) (line string, failed bool) {
	switch {
	case errors.Is(err, ErrEntryNotConfirmed):
		return i18n.T("devices.net_entry_not_confirmed"), true
	case errors.Is(err, keystore.ErrNetPassword):
		return i18n.T("tui.err_net_password_wrong"), true
	case err != nil:
		return i18n.T("tui.generic_error", err), true
	case entering:
		return i18n.T("devices.net_entered", label, confirm), false
	}
	return i18n.T("devices.net_device_added", label, confirm), false
}

// dialEntry connects to the device of e, not a sibling yet, at addr. A
// device whose card was just opened may not be reachable yet over Tor or
// I2P, and a connection over them may stall: each attempt lasts at most
// attemptTimeout and a failed one is retried until DialTimeout.
func (dc *Channel) dialEntry(ctx context.Context, self devchan.Self, e keystore.SiblingEntry, addr string) (*devchan.Session, func(), error) {
	dctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	for {
		sess, closeConn, err := dc.dialEntryOnce(ctx, dctx, self, e, addr)
		if err == nil {
			return sess, closeConn, nil
		}
		client.Dbg("device channel: entry dial to %x: %v", e.DeviceID, err)
		select {
		case <-dctx.Done():
			return nil, nil, err
		case <-time.After(challengeRetryDelay):
		}
	}
}

// dialEntryOnce is one attempt of dialEntry within dctx; the session
// lives until ctx is done.
func (dc *Channel) dialEntryOnce(ctx, dctx context.Context, self devchan.Self, e keystore.SiblingEntry, addr string) (*devchan.Session, func(), error) {
	actx, cancel := context.WithTimeout(dctx, attemptTimeout)
	defer cancel()
	conn, err := dc.dialer()(actx, "tcp", net.JoinHostPort(addr, "80"))
	if err != nil {
		return nil, nil, err
	}
	abort := context.AfterFunc(actx, func() { conn.Close() })
	sess, err := devchan.Dial(conn, self, keystore.PeerOf(e))
	if !abort() || err != nil {
		conn.Close()
		if err == nil {
			err = actx.Err()
		}
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	return sess, func() { stop(); sess.Close() }, nil
}

// askUntil asks a code with p until check accepts it; false when the
// user gives up or the challenge is no longer usable.
func askUntil(p IndoorPrompts, label string, check func(string) error) bool {
	if p.AskCode == nil {
		return false
	}
	wrong := false
	for {
		code, err := p.AskCode(label, wrong)
		if err != nil {
			return false
		}
		err = check(code)
		if errors.Is(err, keystore.ErrConfirmCode) {
			wrong = true
			continue
		}
		return err == nil
	}
}

// samePeer reports whether a and b are the same device keys.
func samePeer(a, b devchan.Peer) bool {
	return bytes.Equal(a.Pub, b.Pub) && bytes.Equal(a.MLDSAPub, b.MLDSAPub)
}

func sendJSON(sess *devchan.Session, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return sess.Send(raw)
}

func recvJSON(sess *devchan.Session, v any) error {
	raw, err := sess.Recv()
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
