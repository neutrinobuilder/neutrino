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

// Package devicenet is the device channel between the sibling devices of
// one identity: heartbeats, alerts, removals and confirmation codes, remote
// nuke and identity updates, shared by the desktop and the Android app.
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
	"sync/atomic"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/devchan"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
	"slices"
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
	msgConfirm       = "confirm_request"
	msgConfirmAck    = "confirm_request_ack"
	msgInvite        = "backup_invite"
	msgInviteAck     = "backup_invite_ack"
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
	// Sealed carries, in a confirm_request frame, the challenge sealed
	// to the receiver's file device key.
	Sealed string `json:"sealed,omitempty"`
	// Invite carries, in a backup_invite frame, the invitation of a
	// backup, made by InviteIssuer (the sender when empty).
	Invite       *keymodel.InviteCert `json:"invite,omitempty"`
	InviteIssuer []byte               `json:"invite_issuer,omitempty"`
}

// Channel is this device's side of the sibling network: the
// Session whose devices section it reads, the file it saves to, the
// dialer leaving from the device hidden service, and the function
// deriving a network address from a public key.
type Channel struct {
	// busy holds the siblings with a heartbeat round, an introduction or
	// a self-alert delivery still running (keys "hb:"/"in:"/"al:" +
	// DeviceID): a new round toward
	// one of them waits for the previous one to end instead of piling
	// up connections over a slow network.
	busyMu sync.Mutex
	busy   map[string]bool

	Session *keystore.UnlockedSlot
	KsPath  string
	// Dial dials over the device hidden service; read with dialer, since
	// Leave replaces it.
	Dial DialFunc
	// Publish, when set, publishes the device hidden service for a file
	// device key, within ctx: Leave publishes the new one with it.
	Publish        func(ctx context.Context, priv ed25519.PrivateKey) (net.Listener, DialFunc)
	AddressFromPub func(ed25519.PublicKey) string
	// ServiceAddress gives the address of a hidden service from its
	// signing and X25519 public keys (a sibling's duress identity).
	ServiceAddress func(pub ed25519.PublicKey, x []byte) string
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
	// DetachAfter is how long a sibling may stay without a sign of life
	// before this device marks it silent and stops waiting for it
	// (keystore.UnlockedSlot.MarkSilentSiblings); OnSilent runs then with
	// its name and latest sign of life, OnBack when it gives a sign of
	// life again. OnDetached runs when a device left the network, removed
	// by the others or on its own, with the line that says so
	// (DetachedLine).
	DetachAfter func() time.Duration
	OnSilent    func(label string, since time.Time)
	OnBack      func(label string)
	OnDetached  func(line string)
	// OnOwnGraphChanged runs when the open identity's own graph gained an
	// item its contacts must learn (a revocation, a removal request): the
	// caller sends them a graph_news knock at once.
	OnOwnGraphChanged func()
	// UpdateState returns the open identity's state sent to the
	// siblings in an identity update; ApplyUpdates merges the updates
	// of the open identity received from them. UpdateExpiry is how long
	// a received update is kept at most.
	UpdateState  func() ([]byte, bool)
	ApplyUpdates func(ups []keystore.Update)
	UpdateExpiry func() time.Duration
	// UpdateEnvelopes is the number of envelopes every update carries
	// at least (sibling_update_envelopes); OnEnvelopesShort runs when
	// the open identity has more recipients than that, with both
	// numbers, once for each count.
	UpdateEnvelopes  func() int
	OnEnvelopesShort func(recipients, envelopes int)
	// envelopesWarned is the recipient count OnEnvelopesShort last ran
	// for.
	envelopesWarned atomic.Int64
	// AdoptRoot applies a new root of the open identity received in a
	// rotation blob (keystore.UnlockedSlot.OpenRootRotations): adopts
	// it, publishes the identity on it and saves; an error leaves the
	// blob to be tried again.
	AdoptRoot func(r keystore.RootRotation) error
	// emptyReset wakes runEmpty when the instant of the next empty
	// update changes.
	emptyReset chan struct{}
	emptyOnce  sync.Once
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
	// OnConfirmCode runs when a sibling asks this device, still to
	// confirm in the network, for its confirmation code: with the
	// requester's name and the code to show on screen.
	OnConfirmCode func(requester, code string)
	// OnSelfConfirmed runs when this device becomes valid in its network
	// and in the open identity while the channel runs (a sibling confirmed
	// it with its code); never for the state found at the start.
	OnSelfConfirmed func()
	// selfValid is the last state checkSelfConfirmed saw: 0 not seen yet,
	// 1 to confirm, 2 valid.
	selfValid atomic.Int32
	// OnConfirmHint runs, once per sibling while the channel runs, when a
	// sibling to confirm in the open identity is held valid by every
	// device valid here (UnlockedSlot.ConfirmHints), with its name.
	OnConfirmHint func(label string)
	// hinted holds, by DeviceID, the siblings OnConfirmHint ran for.
	hinted sync.Map

	// answered holds, by hex DeviceID, whether the latest exchange with
	// each sibling succeeded.
	answeredMu sync.Mutex
	answered   map[shared.HexKey]bool

	// svcMu guards ln and Dial, which Leave replaces; runCtx is the
	// context Start ran the channel with.
	svcMu  sync.Mutex
	ln     net.Listener
	runCtx context.Context
	cancel context.CancelFunc
	// withdrawing is set by withdraw at a trigger: the periodic work is
	// stopped, every incoming connection is closed unanswered, only the
	// outgoing self-alert still runs.
	withdrawing atomic.Bool
	// forceUpdate makes the next check emit the identity's state even if
	// unchanged: a silent sibling came back.
	forceUpdate atomic.Bool
	// kick wakes runHeartbeats ahead of time, so a new message is relayed
	// at once instead of at the next interval.
	kick     chan struct{}
	kickOnce sync.Once
	// saved is signalled by Saved after a write of the open identity's
	// slot; updMu serializes the emission of the identity's state with
	// the application of updates received from the siblings, so an
	// applied update is never sent back as a change.
	saved     chan struct{}
	savedOnce sync.Once
	updMu     sync.Mutex
	// entry is this device's open network card (OpenEntry).
	entry entryState
}

func (dc *Channel) self() (devchan.Self, bool) {
	d, ok := dc.Session.Devices()
	if !ok {
		return devchan.Self{}, false
	}
	return d.DevchanSelf(), true
}

func peerOf(s keystore.SiblingEntry) devchan.Peer {
	return keystore.PeerOf(s)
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
	recorded, back, err := dc.Session.ReceiveHeartbeat(dc.KsPath, *m.Heartbeat)
	if err != nil {
		client.Dbg("device channel: heartbeat: %v", err)
	}
	client.Dbg("device channel: heartbeat from %x: recorded=%v back=%v", peerID, recorded, back)
	if back {
		dc.SiblingBack(peerID)
	}
}

// receiveEntry merges the device data carried by m, delivered by
// sender, reports the devices that entered the sibling list and the
// silent siblings back and, if any device entered, starts a round at
// once to relay them.
func (dc *Channel) receiveEntry(m deviceMsg, sender []byte) error {
	joins, backs, err := dc.Session.ReceiveSiblingEntries(dc.KsPath, m.Siblings, sender)
	if err != nil {
		return err
	}
	for _, e := range m.Siblings {
		client.Dbg("device channel: entry %x from %x merged, joins=%d", e.DeviceID, sender, len(joins))
	}
	for _, id := range backs {
		dc.SiblingBack(id)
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
			client.Dbg("device channel: entry %x to %x: %v", e.DeviceID, s.DeviceID, err)
			return
		}
		if !isMsgType(reply, msgEntryAck) {
			client.Dbg("device channel: entry %x to %x: not acknowledged", e.DeviceID, s.DeviceID)
			continue
		}
		client.Dbg("device channel: entry %x delivered to %x", e.DeviceID, s.DeviceID)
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
	removed, err := dc.Session.ReceiveExit(dc.KsPath, p, sender)
	if err != nil {
		return err
	}
	if removed {
		dc.afterRemoval(before, labels)
	}
	return nil
}

// afterRemoval runs once devices left the network: forgets the
// detached ones on the open identity, reports the alerts closed and the
// devices detached since before, and starts a round at once to relay
// the change.
func (dc *Channel) afterRemoval(before [][]byte, labels map[shared.HexKey]string) {
	dc.forgetDetached()
	dc.reportClosedAlerts(before, labels)
	dc.reportDetached(labels, before)
	dc.Wake()
}

// receiveAlert merges the alert notices delivered by sender, applies to
// the open identity the self-alerts (ApplySelfAlerts), and reports an
// alert newly opened.
func (dc *Channel) receiveAlert(notices []keystore.AlertNotice, sender []byte) error {
	isNew, opened, err := dc.Session.ReceiveAlert(dc.KsPath, notices, sender)
	if err == nil && len(notices) > 0 {
		client.Dbg("device channel: alert about %x from %x: new=%v opened=%v", notices[0].TargetID, sender, isNew, opened)
	}
	if err != nil || !isNew {
		return err
	}
	if changed, err := dc.Session.ApplySelfAlerts(dc.KsPath); err != nil {
		client.Dbg("device channel: self-alerts: %v", err)
	} else if changed && dc.OnOwnGraphChanged != nil {
		dc.OnOwnGraphChanged()
	}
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
		case keystore.DeliveryInvite:
			m, ack = deviceMsg{Type: msgInvite, Invite: nd.Invite, InviteIssuer: nd.InviteIssuer}, msgInviteAck
		default:
			continue
		}
		raw, err := json.Marshal(m)
		if err != nil {
			continue
		}
		reply, err := dc.exchangeWith(ctx, self, s, raw)
		if err != nil {
			client.Dbg("device channel: %s about %x to %x: %v", nd.Kind, nd.About, s.DeviceID, err)
			return
		}
		if !isMsgType(reply, ack) {
			client.Dbg("device channel: %s about %x to %x: not acknowledged", nd.Kind, nd.About, s.DeviceID)
			continue
		}
		client.Dbg("device channel: %s about %x delivered to %x", nd.Kind, nd.About, s.DeviceID)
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
	n, err := dc.Session.RetryPendingExits(dc.KsPath)
	if err != nil {
		client.Dbg("device channel: pending exits: %v", err)
	}
	if n > 0 {
		dc.afterRemoval(before, labels)
	}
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
			// After a trigger the channel answers nobody: no sibling
			// sees this device alive or hands it anything.
			if dc.withdrawing.Load() {
				return
			}
			self, ok := dc.self()
			if !ok {
				return
			}
			sess, err := devchan.AcceptAdmit(conn, self, dc.lookup, dc.admitUnknown)
			if err != nil {
				client.Dbg("device channel: accept: %v", err)
				return
			}
			defer sess.Close()
			if dc.withdrawing.Load() {
				return
			}
			if _, known := dc.lookup(sess.PeerID()); !known {
				// A device entering this network through the open
				// network card: only the entry session.
				_ = conn.SetDeadline(time.Now().Add(DialTimeout))
				raw, err := sess.Recv()
				if err != nil {
					return
				}
				_ = conn.SetDeadline(time.Time{})
				dc.serveEntry(sess, raw)
				return
			}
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
				// The sibling is reachable right now: what it still has
				// to receive goes at once, not at the next round.
				if len(dc.Session.UpdatesFor(sess.PeerID())) > 0 {
					dc.Wake()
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
			case msgInvite:
				if m.Invite != nil {
					issuer := m.InviteIssuer
					if len(issuer) == 0 {
						issuer = sess.PeerID()
					}
					if err := dc.Session.ReceiveInvite(dc.KsPath, issuer, *m.Invite); err != nil {
						client.Dbg("device channel: backup invite: %v", err)
						return
					}
				}
				sendAck(sess, msgInviteAck)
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
			case msgConfirm:
				code, err := dc.Session.ConfirmationCode(m.Sealed)
				if err != nil {
					client.Dbg("device channel: confirmation request from %x: %v", sess.PeerID(), err)
					return
				}
				sendAck(sess, msgConfirmAck)
				if dc.OnConfirmCode != nil {
					dc.OnConfirmCode(SiblingLabel(dc.Session, sess.PeerID()), code)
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
		key := "hb:" + string(s.DeviceID)
		if !dc.claim(key) {
			continue
		}
		go func() {
			defer dc.release(key)
			dc.heartbeatTo(ctx, self, s)
		}()
	}
}

// claim marks key as running, reporting false if it already was.
func (dc *Channel) claim(key string) bool {
	dc.busyMu.Lock()
	defer dc.busyMu.Unlock()
	if dc.busy[key] {
		return false
	}
	if dc.busy == nil {
		dc.busy = map[string]bool{}
	}
	dc.busy[key] = true
	return true
}

// release ends what claim marked as running.
func (dc *Channel) release(key string) {
	dc.busyMu.Lock()
	delete(dc.busy, key)
	dc.busyMu.Unlock()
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
	addr := dc.AddressFromPub(ed25519.PublicKey(s.Device.Sign.Ed))
	if addr == "" {
		return nil, errNoDeviceAddress
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	conn, err := dc.dialer()(ctx, "tcp", net.JoinHostPort(addr, "80"))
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
		dc.checkSelfConfirmed()
		dc.checkConfirmHints()
		dc.reportStale()
		dc.retryPendingExits()
		dc.pruneUpdates()
		dc.introduceAll()
		dc.probeSilent(ctx)
		dc.checkDuressAlarms(ctx)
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
	dc.svcMu.Lock()
	dc.ln, dc.cancel, dc.runCtx = ln, cancel, ctx
	dc.svcMu.Unlock()
	go dc.serve(ln)
	go dc.runHeartbeats(ctx, interval)
	if dc.UpdateState != nil {
		dc.Session.SetOnSaved(dc.Saved)
		dc.tryUpdates()
		go dc.runUpdates(ctx)
		go dc.runEmpty(ctx)
	}
}

// setAnswered records the outcome of an exchange with sibling s and,
// when a sibling that answered stops answering, probes its decoy at
// once.
func (dc *Channel) setAnswered(ctx context.Context, s keystore.SiblingEntry, ok bool) {
	key := shared.KeyOf(s.DeviceID)
	dc.answeredMu.Lock()
	if dc.answered == nil {
		dc.answered = map[shared.HexKey]bool{}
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
	silent := make(map[shared.HexKey]bool, len(dc.answered))
	for k, v := range dc.answered {
		silent[k] = !v
	}
	dc.answeredMu.Unlock()
	for _, s := range d.Siblings {
		if !silent[shared.KeyOf(s.DeviceID)] || len(s.DuressPub) == 0 || d.HasAlert(s.DeviceID) {
			continue
		}
		go dc.duressProbe(ctx, s)
	}
}

// duressAddress returns the address of the hidden service of s's duress
// identity.
func (dc *Channel) duressAddress(s keystore.SiblingEntry) string {
	if dc.ServiceAddress == nil {
		return ""
	}
	return dc.ServiceAddress(ed25519.PublicKey(s.DuressPub), s.DuressX)
}

// reachable reports whether a connection to the service of pub opens
// within DialTimeout.
func (dc *Channel) reachable(ctx context.Context, pub ed25519.PublicKey) bool {
	return dc.reachableAt(ctx, dc.AddressFromPub(pub))
}

// reachableAt reports whether a connection to addr opens within
// DialTimeout.
func (dc *Channel) reachableAt(ctx context.Context, addr string) bool {
	if addr == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	conn, err := dc.dialer()(ctx, "tcp", net.JoinHostPort(addr, "80"))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// duressProbe checks sibling s: when its decoy identity answers and its
// device service does not, the decoy runs only under coercion, so this
// device records what it saw, issues an alert for s without a
// remote_nuke command unless one is already open, and asks the removal
// of s in the open identity (ApplySelfAlerts). Only what this device
// sees itself leads to a removal request.
func (dc *Channel) duressProbe(ctx context.Context, s keystore.SiblingEntry) {
	if !dc.reachableAt(ctx, dc.duressAddress(s)) || dc.reachable(ctx, ed25519.PublicKey(s.Device.Sign.Ed)) {
		return
	}
	opened, err := dc.Session.EmitAlertIfNone(dc.KsPath, s.DeviceID)
	if err != nil {
		client.Dbg("device channel: duress alert: %v", err)
		return
	}
	if _, err := dc.Session.NoteDuressSeen(dc.KsPath, s.DeviceID); err != nil {
		client.Dbg("device channel: duress seen: %v", err)
		return
	}
	if changed, err := dc.Session.ApplySelfAlerts(dc.KsPath); err != nil {
		client.Dbg("device channel: self-alerts: %v", err)
	} else if changed && dc.OnOwnGraphChanged != nil {
		dc.OnOwnGraphChanged()
	}
	dc.Wake()
	if opened && dc.OnAlertOpened != nil {
		dc.OnAlertOpened(s.DeviceID)
	}
}

// checkDuressAlarms probes, in parallel, every sibling with a duress
// alarm from another sibling that this device has not seen itself: the
// alarm counts here only if this device sees the same.
func (dc *Channel) checkDuressAlarms(ctx context.Context) {
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	check := d.DuressToCheck()
	for _, s := range d.Siblings {
		if len(s.DuressPub) == 0 || !slices.ContainsFunc(check, func(id []byte) bool { return bytes.Equal(id, s.DeviceID) }) {
			continue
		}
		key := "dp:" + string(s.DeviceID)
		if !dc.claim(key) {
			continue
		}
		go func() {
			defer dc.release(key)
			dc.duressProbe(ctx, s)
		}()
	}
}

// Stop ends the heartbeats and withdraws the device hidden service.
func (dc *Channel) Stop() {
	if dc.Session != nil {
		dc.Session.SetOnSaved(nil)
	}
	if dc.cancel != nil {
		dc.cancel()
	}
	dc.svcMu.Lock()
	ln := dc.ln
	dc.svcMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

// siblingLabels returns the name of every sibling by hex DeviceID.
func (dc *Channel) siblingLabels() map[shared.HexKey]string {
	d, ok := dc.Session.Devices()
	if !ok {
		return nil
	}
	out := make(map[shared.HexKey]string, len(d.Siblings))
	for _, s := range d.Siblings {
		out[shared.KeyOf(s.DeviceID)] = s.Label
	}
	return out
}

// reportDetached calls OnDetached for every sibling in before that is
// now detached, except the targets of alerts (alerts), reported as
// closed alerts instead.
func (dc *Channel) reportDetached(before map[shared.HexKey]string, alerts [][]byte) {
	if dc.OnDetached == nil || len(before) == 0 {
		return
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	for _, id := range d.Detached {
		key := shared.KeyOf(id.DeviceID)
		label, was := before[key]
		if !was || containsID(alerts, id.DeviceID) {
			continue
		}
		if label == "" {
			label = string(key)
		}
		dc.OnDetached(DetachedLine(label, d.LeftItself(id.DeviceID)))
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
		key := "in:" + string(id)
		if !dc.claim(key) {
			continue
		}
		go func(id []byte) {
			defer dc.release(key)
			dc.Introduce(id)
		}(append([]byte(nil), id...))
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

// reportStale marks silent, on this device, every sibling with no sign
// of life for longer than DetachAfter, and reports each by name: nobody
// waits for it until it is back. The silence alone revokes nothing.
func (dc *Channel) reportStale() {
	if dc.DetachAfter == nil {
		return
	}
	ids, err := dc.Session.MarkSilentSiblings(dc.KsPath, dc.DetachAfter())
	if err != nil {
		client.Dbg("device channel: silent siblings: %v", err)
		return
	}
	if len(ids) == 0 || dc.OnSilent == nil {
		return
	}
	for _, id := range ids {
		if s, ok := siblingOf(dc.Session, id); ok {
			dc.OnSilent(SiblingLabel(dc.Session, id), s.SilentSince())
		}
	}
}

// DetachSibling asks to remove sibling id from the network, signed with
// this device's network key opened with password, and starts a round at
// once to relay the order to the siblings that confirm it.
func (dc *Channel) DetachSibling(id []byte, password string) error {
	if err := dc.Session.DetachSibling(dc.KsPath, password, id); err != nil {
		return err
	}
	dc.signSiblings(password)
	dc.forgetDetached()
	dc.Wake()
	return nil
}

// CosignNetOrder confirms, with this device's network key opened with
// password, the remote nuke or detach of targetID another sibling asked,
// and starts a round at once to relay it. Confirming a remote nuke also
// asks the target's removal in the open identity, as lost or seized from
// the time the issuer declared (ApplySelfAlerts), and in every other
// identity at its opening. complete reports whether the order now holds.
func (dc *Channel) CosignNetOrder(kind string, requesterID, targetID []byte, password string) (complete bool, err error) {
	labels := dc.siblingLabels()
	before := dc.openAlertTargets()
	complete, err = dc.Session.CosignNetOrder(dc.KsPath, password, kind, requesterID, targetID)
	if err != nil {
		return false, err
	}
	if kind == keystore.NetActionRemoteNuke {
		if changed, err := dc.Session.ApplySelfAlerts(dc.KsPath); err != nil {
			return complete, err
		} else if changed {
			if dc.OnOwnGraphChanged != nil {
				dc.OnOwnGraphChanged()
			}
			dc.Saved()
		}
	}
	dc.signSiblings(password)
	if complete && kind == keystore.NetActionDetach {
		dc.afterRemoval(before, labels)
	}
	dc.Wake()
	return complete, nil
}

// RequestConfirmation sends sibling id, a member to confirm, the
// challenge whose code it shows on its screen, and waits for its
// acknowledgement.
func (dc *Channel) RequestConfirmation(ctx context.Context, id []byte) error {
	sealed, err := dc.Session.StartConfirmation(id)
	if err != nil {
		return err
	}
	return dc.sendChallenge(ctx, id, sealed)
}

// RequestRequesterCode sends sibling id, which asked something this
// device is about to confirm, the challenge whose code it shows on its
// screen, and waits for its acknowledgement; the code is then checked
// with keystore.UnlockedSlot.CheckRequesterCode.
func (dc *Channel) RequestRequesterCode(ctx context.Context, id []byte) error {
	sealed, err := dc.Session.StartRequesterCheck(id)
	if err != nil {
		return err
	}
	return dc.sendChallenge(ctx, id, sealed)
}

// sendChallenge sends sibling id a challenge sealed to it, which it opens
// and whose code it shows.
func (dc *Channel) sendChallenge(ctx context.Context, id []byte, sealed string) error {
	self, ok := dc.self()
	if !ok {
		return errNoDeviceAddress
	}
	s, ok := siblingOf(dc.Session, id)
	if !ok {
		return errors.New(i18n.T("keystore.err_sibling_unknown"))
	}
	msg, _ := json.Marshal(deviceMsg{Type: msgConfirm, Sealed: sealed})
	// A sibling just published (a restored device) may not be reachable
	// yet over Tor or I2P, and a connection over them may stall: each
	// attempt lasts at most attemptTimeout and a failed one is retried
	// until DialTimeout; a sibling with no address, or an answer that is
	// not the acknowledgement, is final.
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	for {
		actx, acancel := context.WithTimeout(ctx, attemptTimeout)
		reply, err := dc.exchangeWith(actx, self, s, msg)
		acancel()
		if err == nil {
			if !isMsgType(reply, msgConfirmAck) {
				return errors.New(i18n.T("tui.err_confirm_unreachable"))
			}
			return nil
		}
		client.Dbg("device channel: challenge to %x: %v", s.DeviceID, err)
		if errors.Is(err, errNoDeviceAddress) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(challengeRetryDelay):
		}
	}
}

// challengeRetryDelay is the wait between two attempts to deliver a
// challenge to a sibling not reachable yet.
var challengeRetryDelay = 3 * time.Second

// attemptTimeout bounds one attempt of a connection that is retried
// within DialTimeout, so that a stalled one leaves time for the next.
var attemptTimeout = 40 * time.Second

// ConfirmSibling endorses sibling id with this device's network key
// opened with password, once code matches the one it shows, and starts
// a round at once to relay the endorsement.
func (dc *Channel) ConfirmSibling(id []byte, password, code string) error {
	if err := dc.Session.ConfirmSibling(dc.KsPath, password, id, code); err != nil {
		return err
	}
	dc.Saved()
	dc.Wake()
	return nil
}

// siblingOf returns the sibling entry of id.
func siblingOf(u *keystore.UnlockedSlot, id []byte) (keystore.SiblingEntry, bool) {
	d, ok := u.Devices()
	if !ok {
		return keystore.SiblingEntry{}, false
	}
	for _, s := range d.Siblings {
		if bytes.Equal(s.DeviceID, id) {
			return s, true
		}
	}
	return keystore.SiblingEntry{}, false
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
func (dc *Channel) reportClosedAlerts(before [][]byte, labels map[shared.HexKey]string) {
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
			label := labels[shared.KeyOf(t)]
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

// IssueRemoteNuke signs, with this device's network key opened with
// password, the alert and the command for targetID, with since the time
// from which it is no longer in the user's possession, then starts a
// round at once.
func (dc *Channel) IssueRemoteNuke(targetID []byte, password string, since time.Time) error {
	if err := dc.Session.IssueRemoteNuke(dc.KsPath, password, targetID, since); err != nil {
		return err
	}
	dc.signSiblings(password)
	dc.Wake()
	return nil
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

// withdraw stops the channel's periodic work (heartbeats, identity
// updates) and makes it close every incoming connection unanswered: the
// identity it served is being overwritten, no sibling may see this
// device alive or hand it anything. The device service itself is
// withdrawn by Stop: on I2P its session also carries the outgoing
// self-alert.
func (dc *Channel) withdraw() {
	dc.withdrawing.Store(true)
	if dc.Session != nil {
		dc.Session.SetOnSaved(nil)
	}
	if dc.cancel != nil {
		dc.cancel()
	}
}

// PrepareSelfAlert signs this device's alert for itself, with the reason
// of the trigger (keystore.SelfReason*), and reads the
// siblings to deliver it to. ok is false without siblings. Called by a
// self-destruction trigger: the channel's periodic work stops at once
// (withdraw), with or without siblings.
func (dc *Channel) PrepareSelfAlert(reason string) (SelfAlert, bool) {
	dc.withdraw()
	d, ok := dc.Session.Devices()
	if !ok || len(d.Siblings) == 0 {
		return SelfAlert{}, false
	}
	self, ok := dc.self()
	if !ok {
		return SelfAlert{}, false
	}
	n, err := dc.Session.SelfAlert(reason, dc.envelopes())
	if err != nil {
		client.Dbg("device channel: self-alert: %v", err)
		return SelfAlert{}, false
	}
	return SelfAlert{self: self, siblings: d.Siblings, notice: n}, true
}

// LeaveIdentity emits the open identity's state at once, as it is, then
// stops the channel's periodic work (withdraw) and tries, within ctx, to
// deliver the stored updates to every sibling. Called before this
// device deletes the identity: the state carries its revocation of
// itself (Keystore.RevokeSelf). An update not delivered stays in the
// devices section, sent by the channel of the next identity opened on
// this device.
func (dc *Channel) LeaveIdentity(ctx context.Context) {
	dc.updMu.Lock()
	dc.emitCurrent()
	dc.updMu.Unlock()
	dc.withdraw()
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	self, ok := dc.self()
	if !ok {
		return
	}
	var wg sync.WaitGroup
	for _, s := range d.Siblings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dc.deliverUpdates(ctx, self, s)
		}()
	}
	wg.Wait()
}

// PodSelfAlert returns sa as the rescue pod delivers it: the alert
// message, a copy of the file-level device key, each sibling's address
// on the network in use, and how many acknowledgements end it (the
// network threshold, or every sibling when they are fewer).
func (dc *Channel) PodSelfAlert(sa SelfAlert) *keystore.PodSelfAlert {
	msg, err := json.Marshal(deviceMsg{Type: msgAlert, Notices: []keystore.AlertNotice{sa.notice}})
	if err != nil {
		return nil
	}
	a := &keystore.PodSelfAlert{
		Self: devchan.Self{
			DeviceID:  append([]byte(nil), sa.self.DeviceID...),
			Priv:      append(ed25519.PrivateKey(nil), sa.self.Priv...),
			MLDSASeed: append([]byte(nil), sa.self.MLDSASeed...),
		},
		Msg:     msg,
		AckType: msgAlertAck,
		Need:    min(max(dc.Session.NetThreshold(), 1), len(sa.siblings)),
	}
	for _, s := range sa.siblings {
		addr := ""
		if dc.AddressFromPub != nil {
			addr = dc.AddressFromPub(ed25519.PublicKey(s.Device.Sign.Ed))
		}
		a.Siblings = append(a.Siblings, keystore.PodSibling{Peer: peerOf(s), Address: addr})
	}
	return a
}

// WithdrawWhenUp withdraws the device hidden service once up is closed,
// or after DialTimeout: the duress identity is published first, so this
// device is never invisible on both sides. The self-alert travels with
// the rescue pod (PodSelfAlert). The periodic work stays stopped and
// incoming connections unanswered (withdraw).
func (dc *Channel) WithdrawWhenUp(up <-chan struct{}) {
	dc.withdraw()
	defer dc.Stop()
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

// SilentLine is the Console line announcing a sibling marked silent.
func SilentLine(label string, since time.Time) string {
	return i18n.T("tui.sibling_silent", label, since.Local().Format("2006-01-02 15:04"))
}

// BackLine is the Console line announcing a silent sibling back.
func BackLine(label string) string {
	return i18n.T("tui.sibling_back", label)
}

// SiblingBack reports sibling id back from its silence and sends it the
// whole state of the open identity at once, however many updates it
// missed.
func (dc *Channel) SiblingBack(id []byte) {
	if dc.OnBack != nil {
		dc.OnBack(SiblingLabel(dc.Session, id))
	}
	dc.forceUpdate.Store(true)
	dc.Saved()
}

// SiblingJoinedLine is the Console line announcing a device that
// entered the sibling network.
func SiblingJoinedLine(j keystore.SiblingJoin) string {
	return i18n.T("tui.sibling_joined", j.Label, j.Presenter)
}

// forgetDetached removes the devices detached from the network from the
// open identity's known devices (keystore.UnlockedSlot.ForgetDetachedDevices).
func (dc *Channel) forgetDetached() {
	if err := dc.Session.ForgetDetachedDevices(dc.KsPath); err != nil {
		client.Dbg("device channel: forget detached: %v", err)
	}
}

// checkSelfConfirmed records whether this device is valid in its
// network and in the open identity, and runs OnSelfConfirmed when it
// was to confirm at the previous check and is valid now.
func (dc *Channel) checkSelfConfirmed() {
	if dc.Session == nil || dc.Session.Identity == nil {
		return
	}
	dc.observeSelf(dc.Session.IndoorSelfValid())
}

// checkConfirmHints runs OnConfirmHint for every sibling ConfirmHints
// returns that it did not run for yet.
func (dc *Channel) checkConfirmHints() {
	if dc.Session == nil || dc.Session.Identity == nil || dc.OnConfirmHint == nil {
		return
	}
	dc.noteHints(dc.Session.ConfirmHints(), func(id []byte) string { return SiblingLabel(dc.Session, id) })
}

// noteHints runs OnConfirmHint, with the name label gives, for each of
// ids it did not run for yet.
func (dc *Channel) noteHints(ids [][]byte, label func([]byte) string) {
	for _, id := range ids {
		if _, seen := dc.hinted.LoadOrStore(string(id), true); !seen {
			dc.OnConfirmHint(label(id))
		}
	}
}

// observeSelf records valid as this device's state and runs
// OnSelfConfirmed on a change from to confirm to valid.
func (dc *Channel) observeSelf(valid bool) {
	now := int32(1)
	if valid {
		now = 2
	}
	if prev := dc.selfValid.Swap(now); prev == 1 && now == 2 && dc.OnSelfConfirmed != nil {
		dc.OnSelfConfirmed()
	}
}
