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
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// DialTimeout bounds one connection to a sibling, handshake and
// exchange included.
const DialTimeout = 2 * time.Minute

// errNoDeviceAddress: no network address derives from a sibling's
// device key with the network in use.
var errNoDeviceAddress = errors.New("device channel: no address for the sibling")

// Message types of the device channel. Every connection carries one
// message of one type and its reply, then closes.
const (
	msgHeartbeat     = "heartbeat"
	msgEntry         = "device_entry"
	msgEntryAck      = "device_entry_ack"
	msgExit          = "network_exit"
	msgExitAck       = "network_exit_ack"
	msgAlert         = "alert"
	msgAlertAck      = "alert_ack"
	msgAlertDone     = "alert_done"
	msgAlertDoneAck  = "alert_done_ack"
	msgUpdate        = "identity_update"
	msgUpdateAck     = "identity_update_ack"
	msgRemoteNuke    = "remote_nuke"
	msgRemoteNukeAck = "remote_nuke_ack"
)

// deviceMsg is the one frame each side sends after the handshake.
type deviceMsg struct {
	Type      string                  `json:"type"`
	Heartbeat *keystore.Heartbeat     `json:"heartbeat,omitempty"`
	Siblings  []keystore.SiblingEntry `json:"siblings,omitempty"`
	// Siblings carries, in a device_entry frame, the data of one device.
	// Proof carries the signed proof of a network_exit frame and the
	// signed command of a remote_nuke frame; Notices the alert of an
	// alert frame; Done the state of an alert_done frame; Blob the
	// update of an identity_update frame, Ack its acknowledgement.
	Proof   *keystore.NetProof     `json:"proof,omitempty"`
	Notices []keystore.AlertNotice `json:"notices,omitempty"`
	Done    *keystore.AlertDone    `json:"done,omitempty"`
	Blob    *devchan.Blob          `json:"blob,omitempty"`
	Ack     *devchan.Ack           `json:"ack,omitempty"`
}

// Channel is this device's side of the sibling network: the
// Session whose devices section it reads, the file it saves to, the
// dialer leaving from the device hidden service, and the function
// deriving a network address from a public key.
type Channel struct {
	Session        *keystore.UnlockedSlot
	KsPath         string
	Dial           func(context.Context, string, string) (net.Conn, error)
	AddressFromPub func(ed25519.PublicKey) string
	// OnNuke runs when a sibling sends this device a remote_nuke
	// command, after the acknowledgement; OnNukeAck when a target
	// acknowledged this device's command, with the target's name.
	OnNuke    func()
	OnNukeAck func(label string)
	// OnAlertClosed runs when an alert closes on receiving a sibling's
	// state, with the target's name. OnAlertOpened runs, with the
	// target's DeviceID, when an alert opens on this device: received
	// from a sibling or issued by this device's own duress probe.
	OnAlertClosed func(label string)
	OnAlertOpened func(targetID []byte)
	// DetachAfter is how long a sibling may stay without a sign of life;
	// OnStale runs, at the start of every round, for each sibling past
	// it. OnDetached runs when another sibling detached a device, with
	// its name.
	DetachAfter func() time.Duration
	OnStale     func(s keystore.SiblingEntry)
	OnDetached  func(label string)
	// UpdateState returns the open identity's state sent to the
	// siblings in an identity update; ApplyUpdates merges the updates
	// of the open identity received from them. UpdateExpiry is how long
	// a received update is kept at most.
	UpdateState  func() ([]byte, bool)
	ApplyUpdates func(ups []keystore.Update)
	UpdateExpiry func() time.Duration
	// emptyW is the upper bound of the wait before the next empty
	// update, emptyPending the blobs still to emit before each pending
	// reduction of emptyW takes effect; emptyReset wakes runEmpty when
	// the instant of the next empty update changes.
	emptyMu      sync.Mutex
	emptyW       time.Duration
	emptyPending []int
	emptyReset   chan struct{}
	emptyOnce    sync.Once
	// Introduce sends this device's sibling entries, over the identity's
	// own channel, to a sibling that does not know it yet (Introduce),
	// at the start of every round until a handshake with it succeeds.
	Introduce func(id []byte)
	// OnSiblingJoined runs for every device that entered the sibling
	// list from data a sibling delivered.
	OnSiblingJoined func(j keystore.SiblingJoin)
	// OnSiblingsSigned runs with the names of the siblings this device
	// signed with its device network password.
	OnSiblingsSigned func(labels []string)

	// answered holds, by hex DeviceID, whether the latest exchange with
	// each sibling succeeded; reached the siblings that answered a
	// heartbeat sent by this device since Start, so had the chance to
	// hand it a pending remote_nuke command (RotationQuorum).
	answeredMu sync.Mutex
	answered   map[string]bool
	reached    map[string]bool

	ln     net.Listener
	cancel context.CancelFunc
	// kick wakes runHeartbeats ahead of time, so a new message is relayed
	// at once instead of at the next interval.
	kick     chan struct{}
	kickOnce sync.Once
}

func (dc *Channel) self() (devchan.Self, bool) {
	d, ok := dc.Session.Devices()
	if !ok {
		return devchan.Self{}, false
	}
	return devchan.Self{DeviceID: d.DeviceID, Priv: d.DevicePrivKey(), MLDSASeed: d.DeviceMLDSAKey}, true
}

func peerOf(s keystore.SiblingEntry) devchan.Peer {
	return devchan.Peer{DeviceID: s.DeviceID, Pub: ed25519.PublicKey(s.DevicePub), MLDSAPub: s.DeviceMLDSAPub}
}

// lookup resolves a DeviceID against the sibling list read at that
// moment.
func (dc *Channel) lookup(id []byte) (devchan.Peer, bool) {
	d, ok := dc.Session.Devices()
	if !ok {
		return devchan.Peer{}, false
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return peerOf(s), true
		}
	}
	return devchan.Peer{}, false
}

// heartbeatMsg returns this device's heartbeat frame: its DeviceID and
// a timestamp signed with its device key.
func (dc *Channel) heartbeatMsg() ([]byte, bool) {
	return dc.heartbeatReply(nil)
}

// heartbeatReply returns this device's heartbeat frame for peerID,
// carrying the remote_nuke command pending for peerID, if any, so a
// target that contacts this device receives it in the same exchange.
func (dc *Channel) heartbeatReply(peerID []byte) ([]byte, bool) {
	hb, ok, err := dc.Session.Heartbeat()
	if err != nil || !ok {
		return nil, false
	}
	m := deviceMsg{Type: msgHeartbeat, Heartbeat: &hb}
	if len(peerID) > 0 {
		if proof, ok := dc.Session.PendingRemoteNuke(peerID); ok {
			m.Proof = &proof
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// mergeHeartbeat records the sign of life carried by raw, if it is a
// heartbeat frame of peerID, the sibling at the other end of the
// Session.
func (dc *Channel) mergeHeartbeat(raw, peerID []byte) {
	var m deviceMsg
	if err := json.Unmarshal(raw, &m); err != nil || m.Type != msgHeartbeat || m.Heartbeat == nil || !bytes.Equal(m.Heartbeat.DeviceID, peerID) {
		return
	}
	if _, err := dc.Session.ReceiveHeartbeat(dc.KsPath, *m.Heartbeat); err != nil {
		client.Dbg("device channel: heartbeat: %v", err)
	}
}

// receiveEntry merges the device data carried by m, delivered by
// sender, reports the devices that entered the sibling list and, if
// any did, starts a round at once to relay them.
func (dc *Channel) receiveEntry(m deviceMsg, sender []byte) error {
	joins, err := dc.Session.ReceiveSiblingEntries(dc.KsPath, m.Siblings, sender)
	if err != nil {
		return err
	}
	for _, j := range joins {
		if dc.OnSiblingJoined != nil {
			dc.OnSiblingJoined(j)
		}
	}
	if len(joins) > 0 {
		dc.Wake()
	}
	return nil
}

// deliverEntries sends sibling s, each in its own connection, the
// device data queued for it, dropping each one s acknowledges.
func (dc *Channel) deliverEntries(ctx context.Context, self devchan.Self, s keystore.SiblingEntry) {
	entries, err := dc.Session.EntriesFor(s.DeviceID)
	if err != nil {
		client.Dbg("device channel: entries for %x: %v", s.DeviceID, err)
		return
	}
	for _, e := range entries {
		msg, err := json.Marshal(deviceMsg{Type: msgEntry, Siblings: []keystore.SiblingEntry{e}})
		if err != nil {
			continue
		}
		reply, err := dc.exchangeWith(ctx, self, s, msg)
		if err != nil {
			return
		}
		if !isMsgType(reply, msgEntryAck) {
			continue
		}
		if err := dc.Session.AckEntry(dc.KsPath, s.DeviceID, e.DeviceID); err != nil {
			client.Dbg("device channel: entry ack: %v", err)
		}
	}
}

// receiveExit applies the exit proof p delivered by sender and reports
// what it changed.
func (dc *Channel) receiveExit(p keystore.NetProof, sender []byte) error {
	labels := dc.siblingLabels()
	before := dc.openAlertTargets()
	removed, err := dc.Session.ReceiveExit(dc.KsPath, p, sender, dc.detachLimit())
	if err != nil {
		return err
	}
	if removed {
		dc.afterRemoval(before, labels)
	}
	return nil
}

// afterRemoval runs once devices left the network: queues the
// revocations on the open identity, reports the alerts closed and the
// devices detached since before, and starts a round at once to relay
// the change.
func (dc *Channel) afterRemoval(before [][]byte, labels map[string]string) {
	dc.applyAlertRevocations()
	dc.reportClosedAlerts(before, labels)
	dc.reportDetached(labels, before)
	dc.Wake()
}

// receiveAlert merges the alert notices delivered by sender, queues the
// revocations of its target and reports an alert newly opened.
func (dc *Channel) receiveAlert(notices []keystore.AlertNotice, sender []byte) error {
	isNew, opened, err := dc.Session.ReceiveAlert(dc.KsPath, notices, sender)
	if err != nil || !isNew {
		return err
	}
	dc.applyAlertRevocations()
	dc.Wake()
	if opened && dc.OnAlertOpened != nil && len(notices) > 0 {
		dc.OnAlertOpened(notices[0].TargetID)
	}
	return nil
}

// receiveAlertDone records the state s delivered by sender and reports
// the alerts it closed.
func (dc *Channel) receiveAlertDone(s keystore.AlertDone, sender []byte) error {
	labels := dc.siblingLabels()
	before := dc.openAlertTargets()
	isNew, err := dc.Session.ReceiveAlertDone(dc.KsPath, s, sender)
	if err != nil || !isNew {
		return err
	}
	dc.afterRemoval(before, labels)
	return nil
}

// deliverNet sends sibling s, each in its own connection, the exit
// proofs, alerts and states queued for it, dropping each one s
// acknowledges.
func (dc *Channel) deliverNet(ctx context.Context, self devchan.Self, s keystore.SiblingEntry) {
	for _, nd := range dc.Session.DeliveriesFor(s.DeviceID) {
		var m deviceMsg
		var ack string
		switch nd.Kind {
		case keystore.DeliveryExit:
			m, ack = deviceMsg{Type: msgExit, Proof: nd.Exit}, msgExitAck
		case keystore.DeliveryAlert:
			m, ack = deviceMsg{Type: msgAlert, Notices: nd.Notices}, msgAlertAck
		case keystore.DeliveryAlertDone:
			m, ack = deviceMsg{Type: msgAlertDone, Done: nd.Done}, msgAlertDoneAck
		default:
			continue
		}
		raw, err := json.Marshal(m)
		if err != nil {
			continue
		}
		reply, err := dc.exchangeWith(ctx, self, s, raw)
		if err != nil {
			return
		}
		if !isMsgType(reply, ack) {
			continue
		}
		if err := dc.Session.AckDelivery(dc.KsPath, s.DeviceID, nd); err != nil {
			client.Dbg("device channel: delivery ack: %v", err)
		}
	}
}

// sendAck answers the message just handled with its acknowledgement.
func sendAck(sess *devchan.Session, t string) {
	ack, _ := json.Marshal(deviceMsg{Type: t})
	_ = sess.Send(ack)
}

// retryPendingExits applies the exit proofs whose signer became known.
func (dc *Channel) retryPendingExits() {
	labels := dc.siblingLabels()
	before := dc.openAlertTargets()
	n, err := dc.Session.RetryPendingExits(dc.KsPath, dc.detachLimit())
	if err != nil {
		client.Dbg("device channel: pending exits: %v", err)
	}
	if n > 0 {
		dc.afterRemoval(before, labels)
	}
}

// detachLimit is DetachAfter(), or a duration no sibling ever reaches
// when unset.
func (dc *Channel) detachLimit() time.Duration {
	if dc.DetachAfter == nil {
		return time.Duration(1<<63 - 1)
	}
	return dc.DetachAfter()
}

// serve accepts connections on the device hidden service, runs the
// devchan handshake on each, then answers the one message it carries
// according to its type. Returns when ln is closed.
func (dc *Channel) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			self, ok := dc.self()
			if !ok {
				return
			}
			sess, err := devchan.Accept(conn, self, dc.lookup)
			if err != nil {
				return
			}
			defer sess.Close()
			dc.introduced(sess.PeerID())
			_ = conn.SetDeadline(time.Now().Add(DialTimeout))
			raw, err := sess.Recv()
			if err != nil {
				return
			}
			var m deviceMsg
			if json.Unmarshal(raw, &m) != nil {
				return
			}
			switch m.Type {
			case msgHeartbeat:
				dc.mergeHeartbeat(raw, sess.PeerID())
				if reply, ok := dc.heartbeatReply(sess.PeerID()); ok {
					_ = sess.Send(reply)
				}
			case msgRemoteNukeAck:
				// The target confirms a command it received in a
				// heartbeat reply.
				if m.Proof == nil || !bytes.Equal(m.Proof.TargetID, sess.PeerID()) {
					return
				}
				sendAck(sess, msgRemoteNukeAck)
				if _, ok := dc.Session.PendingRemoteNuke(sess.PeerID()); ok {
					dc.remoteNukeAcked(sess.PeerID(), SiblingLabel(dc.Session, sess.PeerID()))
				}
			case msgEntry:
				if err := dc.receiveEntry(m, sess.PeerID()); err != nil {
					client.Dbg("device channel: device entry: %v", err)
					return
				}
				sendAck(sess, msgEntryAck)
			case msgExit:
				if m.Proof != nil {
					if err := dc.receiveExit(*m.Proof, sess.PeerID()); err != nil {
						client.Dbg("device channel: network exit: %v", err)
						return
					}
				}
				sendAck(sess, msgExitAck)
			case msgAlert:
				if err := dc.receiveAlert(m.Notices, sess.PeerID()); err != nil {
					client.Dbg("device channel: alert: %v", err)
					return
				}
				sendAck(sess, msgAlertAck)
			case msgAlertDone:
				if m.Done != nil {
					if err := dc.receiveAlertDone(*m.Done, sess.PeerID()); err != nil {
						client.Dbg("device channel: alert done: %v", err)
						return
					}
				}
				sendAck(sess, msgAlertDoneAck)
			case msgUpdate:
				if m.Blob == nil {
					return
				}
				isNew, err := dc.Session.ReceiveUpdate(dc.KsPath, *m.Blob)
				if err != nil {
					client.Dbg("device channel: identity update: %v", err)
					return
				}
				ack, err := dc.Session.UpdateAck(*m.Blob)
				if err != nil {
					return
				}
				reply, _ := json.Marshal(deviceMsg{Type: msgUpdateAck, Ack: &ack})
				_ = sess.Send(reply)
				if isNew {
					dc.tryUpdates()
					dc.Wake()
				}
			case msgRemoteNuke:
				if m.Proof == nil || !dc.Session.ValidRemoteNuke(*m.Proof) {
					client.Dbg("device channel: remote_nuke without a valid signature, delivered by %x", sess.PeerID())
					return
				}
				sendAck(sess, msgRemoteNukeAck)
				if dc.OnNuke != nil {
					dc.OnNuke()
				}
			}
		}()
	}
}

// heartbeatOnce connects to every known sibling and exchanges
// heartbeats with each, in parallel.
func (dc *Channel) heartbeatOnce(ctx context.Context) {
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	self, ok := dc.self()
	if !ok {
		return
	}
	for _, s := range d.Siblings {
		go dc.heartbeatTo(ctx, self, s)
	}
}

// heartbeatTo runs one round with sibling s, each message type in its
// own connection: the heartbeat first, whose outcome tells whether s
// answers; then a pending remote_nuke command for s, or else the device
// data, exit proofs, alerts, states and identity updates queued for s.
func (dc *Channel) heartbeatTo(ctx context.Context, self devchan.Self, s keystore.SiblingEntry) {
	msg, ok := dc.heartbeatMsg()
	if !ok {
		return
	}
	reply, err := dc.exchangeWith(ctx, self, s, msg)
	if err != nil {
		client.Dbg("device channel: heartbeat %x: %v", s.DeviceID, err)
		dc.setAnswered(ctx, s, false)
		return
	}
	dc.setAnswered(ctx, s, true)
	dc.mergeHeartbeat(reply, s.DeviceID)
	if dc.takeRemoteNuke(ctx, self, s, reply) {
		return
	}
	dc.setReached(s)
	if proof, ok := dc.Session.PendingRemoteNuke(s.DeviceID); ok {
		dc.sendRemoteNuke(ctx, self, s, proof)
		return
	}
	dc.deliverEntries(ctx, self, s)
	dc.deliverNet(ctx, self, s)
	dc.deliverUpdates(ctx, self, s)
}

// exchangeWith opens a connection to sibling s, runs the handshake,
// sends msg and returns the reply, within DialTimeout.
func (dc *Channel) exchangeWith(ctx context.Context, self devchan.Self, s keystore.SiblingEntry, msg []byte) ([]byte, error) {
	addr := dc.AddressFromPub(ed25519.PublicKey(s.DevicePub))
	if addr == "" {
		return nil, errNoDeviceAddress
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	conn, err := dc.Dial(ctx, "tcp", net.JoinHostPort(addr, "80"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	sess, err := devchan.Dial(conn, self, peerOf(s))
	if err != nil {
		return nil, err
	}
	dc.introduced(s.DeviceID)
	if err := sess.Send(msg); err != nil {
		return nil, err
	}
	return sess.Recv()
}

// runHeartbeats exchanges heartbeats with every sibling right away, then
// every interval() until ctx is done.
func (dc *Channel) runHeartbeats(ctx context.Context, interval func() time.Duration) {
	for {
		dc.reportStale()
		dc.retryPendingExits()
		dc.pruneUpdates()
		dc.introduceAll()
		dc.probeSilent(ctx)
		dc.heartbeatOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval()):
		case <-dc.kickCh():
		}
	}
}

// Start serves ln and runs the heartbeats until stop is called or
// parent is done.
func (dc *Channel) Start(parent context.Context, ln net.Listener, interval func() time.Duration) {
	ctx, cancel := context.WithCancel(parent)
	dc.ln, dc.cancel = ln, cancel
	go dc.serve(ln)
	go dc.runHeartbeats(ctx, interval)
	if dc.UpdateState != nil {
		dc.tryUpdates()
		go dc.runUpdates(ctx)
		go dc.runEmpty(ctx)
	}
}

// setAnswered records the outcome of an exchange with sibling s and,
// when a sibling that answered stops answering, probes its decoy at
// once.
func (dc *Channel) setAnswered(ctx context.Context, s keystore.SiblingEntry, ok bool) {
	key := hex.EncodeToString(s.DeviceID)
	dc.answeredMu.Lock()
	if dc.answered == nil {
		dc.answered = map[string]bool{}
	}
	was, known := dc.answered[key]
	dc.answered[key] = ok
	dc.answeredMu.Unlock()
	if known && was && !ok {
		go dc.duressProbe(ctx, s)
	}
}

// probeSilent probes, in parallel, every sibling whose latest exchange
// failed and with no alert for it.
func (dc *Channel) probeSilent(ctx context.Context) {
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	dc.answeredMu.Lock()
	silent := make(map[string]bool, len(dc.answered))
	for k, v := range dc.answered {
		silent[k] = !v
	}
	dc.answeredMu.Unlock()
	for _, s := range d.Siblings {
		if !silent[hex.EncodeToString(s.DeviceID)] || len(s.DuressPub) == 0 || d.HasAlert(s.DeviceID) {
			continue
		}
		go dc.duressProbe(ctx, s)
	}
}

// reachable reports whether a connection to the service of pub opens
// within DialTimeout.
func (dc *Channel) reachable(ctx context.Context, pub ed25519.PublicKey) bool {
	addr := dc.AddressFromPub(pub)
	if addr == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	conn, err := dc.Dial(ctx, "tcp", net.JoinHostPort(addr, "80"))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// duressProbe issues an alert for sibling s, without a remote_nuke
// command, when its decoy identity answers and its device service does
// not: the decoy runs only under coercion.
func (dc *Channel) duressProbe(ctx context.Context, s keystore.SiblingEntry) {
	if !dc.reachable(ctx, ed25519.PublicKey(s.DuressPub)) || dc.reachable(ctx, ed25519.PublicKey(s.DevicePub)) {
		return
	}
	if d, ok := dc.Session.Devices(); !ok || d.HasAlert(s.DeviceID) {
		return
	}
	if err := dc.Session.EmitAlert(dc.KsPath, s.DeviceID); err != nil {
		client.Dbg("device channel: duress alert: %v", err)
		return
	}
	dc.applyAlertRevocations()
	dc.Wake()
	if dc.OnAlertOpened != nil {
		dc.OnAlertOpened(s.DeviceID)
	}
}

// Stop ends the heartbeats and withdraws the device hidden service.
func (dc *Channel) Stop() {
	if dc.cancel != nil {
		dc.cancel()
	}
	if dc.ln != nil {
		_ = dc.ln.Close()
	}
}

// siblingLabels returns the name of every sibling by hex DeviceID.
func (dc *Channel) siblingLabels() map[string]string {
	d, ok := dc.Session.Devices()
	if !ok {
		return nil
	}
	out := make(map[string]string, len(d.Siblings))
	for _, s := range d.Siblings {
		out[hex.EncodeToString(s.DeviceID)] = s.Label
	}
	return out
}

// reportDetached calls OnDetached for every sibling in before that is
// now detached, except the targets of alerts (alerts), reported as
// closed alerts instead.
func (dc *Channel) reportDetached(before map[string]string, alerts [][]byte) {
	if dc.OnDetached == nil || len(before) == 0 {
		return
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	for _, id := range d.Detached {
		key := hex.EncodeToString(id.DeviceID)
		label, was := before[key]
		if !was || containsID(alerts, id.DeviceID) {
			continue
		}
		if label == "" {
			label = key
		}
		dc.OnDetached(label)
	}
}

// introduceAll calls Introduce, in parallel, for every sibling this
// device still has to Introduce itself to.
func (dc *Channel) introduceAll() {
	if dc.Introduce == nil {
		return
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	for _, id := range d.Introduce {
		go dc.Introduce(append([]byte(nil), id...))
	}
}

// introduced drops id from the siblings still to Introduce to, once a
// handshake with it succeeded.
func (dc *Channel) introduced(id []byte) {
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	for _, x := range d.Introduce {
		if bytes.Equal(x, id) {
			if err := dc.Session.ClearIntroduction(dc.KsPath, id); err != nil {
				client.Dbg("device channel: clear introduction: %v", err)
			}
			return
		}
	}
}

// reportStale calls OnStale for every sibling whose latest sign of life
// is older than DetachAfter.
func (dc *Channel) reportStale() {
	if dc.OnStale == nil || dc.DetachAfter == nil {
		return
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	limit := dc.DetachAfter()
	for _, s := range d.Siblings {
		if since := s.SilentSince(); !since.IsZero() && time.Since(since) > limit {
			dc.OnStale(s)
		}
	}
}

// DetachSibling removes sibling id from the network, signed with this
// device's network key opened with password, queues on the open
// identity the revocations of its device key and starts a round at once
// to relay the removal.
func (dc *Channel) DetachSibling(id []byte, password string) error {
	if err := dc.Session.DetachSibling(dc.KsPath, password, id, dc.detachLimit()); err != nil {
		return err
	}
	dc.signSiblings(password)
	dc.applyAlertRevocations()
	dc.Wake()
	return nil
}

// openAlertTargets returns the targets of the alerts open right now.
func (dc *Channel) openAlertTargets() [][]byte {
	d, ok := dc.Session.Devices()
	if !ok {
		return nil
	}
	out := make([][]byte, 0, len(d.Alerts))
	for _, a := range d.Alerts {
		out = append(out, a.TargetID)
	}
	return out
}

// reportClosedAlerts calls OnAlertClosed for every target in before
// whose alert is no longer open, named from labels (the names read
// before the closing target left the sibling list).
func (dc *Channel) reportClosedAlerts(before [][]byte, labels map[string]string) {
	if dc.OnAlertClosed == nil || len(before) == 0 {
		return
	}
	now := dc.openAlertTargets()
	for _, t := range before {
		open := false
		for _, n := range now {
			if bytes.Equal(t, n) {
				open = true
				break
			}
		}
		if !open {
			label := labels[hex.EncodeToString(t)]
			if label == "" {
				label = hex.EncodeToString(t)
			}
			dc.OnAlertClosed(label)
		}
	}
}

// SiblingLabel returns the name of sibling id, or its hex DeviceID if
// it has none or is unknown.
func SiblingLabel(u *keystore.UnlockedSlot, id []byte) string {
	if d, ok := u.Devices(); ok {
		for _, s := range d.Siblings {
			if bytes.Equal(s.DeviceID, id) && s.Label != "" {
				return s.Label
			}
		}
	}
	return hex.EncodeToString(id)
}

// MarkAlertDone sets this device to state 1 on the alert for targetID
// and starts a round at once to relay it.
func (dc *Channel) MarkAlertDone(targetID []byte) (closed bool, err error) {
	closed, err = dc.Session.MarkAlertDone(dc.KsPath, targetID)
	if err != nil {
		return false, err
	}
	dc.Wake()
	return closed, nil
}

func (dc *Channel) kickCh() chan struct{} {
	dc.kickOnce.Do(func() { dc.kick = make(chan struct{}, 1) })
	return dc.kick
}

// Wake asks runHeartbeats for an immediate round.
func (dc *Channel) Wake() {
	select {
	case dc.kickCh() <- struct{}{}:
	default:
	}
}

// sendRemoteNuke sends the remote_nuke command to target s in its own
// connection and, on its acknowledgement, drops the command from the
// pending queue.
func (dc *Channel) sendRemoteNuke(ctx context.Context, self devchan.Self, s keystore.SiblingEntry, proof keystore.NetProof) {
	cmd, _ := json.Marshal(deviceMsg{Type: msgRemoteNuke, Proof: &proof})
	reply, err := dc.exchangeWith(ctx, self, s, cmd)
	if err != nil || !isMsgType(reply, msgRemoteNukeAck) {
		return
	}
	dc.remoteNukeAcked(s.DeviceID, s.Label)
}

// remoteNukeAcked drops the command for target id, acknowledged by it,
// and reports its name.
func (dc *Channel) remoteNukeAcked(id []byte, label string) {
	if err := dc.Session.ClearRemoteNuke(dc.KsPath, id); err != nil {
		client.Dbg("device channel: clear remote_nuke: %v", err)
	}
	if dc.OnNukeAck != nil {
		dc.OnNukeAck(label)
	}
}

// takeRemoteNuke runs a remote_nuke command for this device carried by
// reply, the heartbeat reply of sibling s: it confirms the command to s
// in its own connection, then runs the nuke callback. Reports whether a
// valid command was there.
func (dc *Channel) takeRemoteNuke(ctx context.Context, self devchan.Self, s keystore.SiblingEntry, reply []byte) bool {
	var m deviceMsg
	if json.Unmarshal(reply, &m) != nil || m.Proof == nil || !dc.Session.ValidRemoteNuke(*m.Proof) {
		return false
	}
	ack, _ := json.Marshal(deviceMsg{Type: msgRemoteNukeAck, Proof: m.Proof})
	if _, err := dc.exchangeWith(ctx, self, s, ack); err != nil {
		client.Dbg("device channel: remote_nuke ack to %x: %v", s.DeviceID, err)
	}
	if dc.OnNuke != nil {
		dc.OnNuke()
	}
	return true
}

// setReached records that sibling s answered a heartbeat of this device
// with no remote_nuke command for it.
func (dc *Channel) setReached(s keystore.SiblingEntry) {
	dc.answeredMu.Lock()
	if dc.reached == nil {
		dc.reached = map[string]bool{}
	}
	dc.reached[hex.EncodeToString(s.DeviceID)] = true
	dc.answeredMu.Unlock()
}

// IssueRemoteNuke signs, with this device's network key opened with
// password, the alert and the command for targetID, then starts a round
// at once.
func (dc *Channel) IssueRemoteNuke(targetID []byte, password string) error {
	if err := dc.Session.IssueRemoteNuke(dc.KsPath, password, targetID); err != nil {
		return err
	}
	dc.signSiblings(password)
	dc.applyAlertRevocations()
	dc.Wake()
	return nil
}

// applyAlertRevocations queues, on the open identity, the revocations
// of every alert target or detached device that hosts it
// (ApplyAlertRevocations).
func (dc *Channel) applyAlertRevocations() {
	if _, err := dc.Session.ApplyAlertRevocations(dc.KsPath); err != nil {
		client.Dbg("device channel: alert revocations: %v", err)
	}
}

func isMsgType(raw []byte, t string) bool {
	var m deviceMsg
	return json.Unmarshal(raw, &m) == nil && m.Type == t
}

func containsID(ids [][]byte, id []byte) bool {
	for _, x := range ids {
		if bytes.Equal(x, id) {
			return true
		}
	}
	return false
}

// SelfAlert is what a trigger needs to announce itself to the
// siblings, read while the devices section is still readable.
type SelfAlert struct {
	self     devchan.Self
	siblings []keystore.SiblingEntry
	notice   keystore.AlertNotice
}

// PrepareSelfAlert signs this device's alert for itself and reads the
// siblings to deliver it to. ok is false without siblings.
func (dc *Channel) PrepareSelfAlert() (SelfAlert, bool) {
	d, ok := dc.Session.Devices()
	if !ok || len(d.Siblings) == 0 {
		return SelfAlert{}, false
	}
	self, ok := dc.self()
	if !ok {
		return SelfAlert{}, false
	}
	n, err := dc.Session.SelfAlert()
	if err != nil {
		client.Dbg("device channel: self-alert: %v", err)
		return SelfAlert{}, false
	}
	return SelfAlert{self: self, siblings: d.Siblings, notice: n}, true
}

// DeliverSelfAlert sends sa's alert to every sibling, retrying until one
// of them acknowledged it or timeout passes, then withdraws the device
// hidden service, never before up is closed: the duress identity is
// published first, so this device is never invisible on both sides.
func (dc *Channel) DeliverSelfAlert(ctx context.Context, up <-chan struct{}, timeout time.Duration, sa SelfAlert) {
	defer dc.Stop()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg, err := json.Marshal(deviceMsg{Type: msgAlert, Notices: []keystore.AlertNotice{sa.notice}})
	if err == nil {
		delivered := make(chan struct{}, len(sa.siblings))
	retry:
		for {
			for _, s := range sa.siblings {
				go func(s keystore.SiblingEntry) {
					reply, err := dc.exchangeWith(ctx, sa.self, s, msg)
					if err == nil && isMsgType(reply, msgAlertAck) {
						select {
						case delivered <- struct{}{}:
						default:
						}
					}
				}(s)
			}
			select {
			case <-delivered:
				break retry
			case <-ctx.Done():
				break retry
			case <-time.After(5 * time.Second):
			}
		}
	}
	select {
	case <-up:
	case <-time.After(DialTimeout):
	}
}

// signSiblings signs, with this device's network key opened with
// password, every sibling it has not signed yet (SignSiblings) and
// reports their names.
func (dc *Channel) signSiblings(password string) {
	labels := SignSiblings(dc.Session, dc.KsPath, password)
	if len(labels) > 0 && dc.OnSiblingsSigned != nil {
		dc.OnSiblingsSigned(labels)
	}
}

// SignSiblings runs u.SignSiblings and returns the names of the
// devices signed, logging an error instead of returning it: signing is
// a side effect of an action that already succeeded.
func SignSiblings(u *keystore.UnlockedSlot, path, password string) []string {
	labels, err := u.SignSiblings(path, password)
	if err != nil {
		client.Dbg("device channel: sign siblings: %v", err)
		return nil
	}
	return labels
}

// SiblingsSignedLine is the Console line naming the devices signed.
func SiblingsSignedLine(labels []string) string {
	return i18n.T("tui.siblings_signed", strings.Join(labels, ", "))
}

// SiblingJoinedLine is the Console line announcing a device that
// entered the sibling network.
func SiblingJoinedLine(j keystore.SiblingJoin) string {
	return i18n.T("tui.sibling_joined", j.Label, j.Presenter)
}
