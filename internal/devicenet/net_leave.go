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
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/podrevoke"
)

// LeaveDeliveryTime bounds the delivery of a leave notice to the former
// siblings: a sibling that acknowledges it relays it to the others.
const LeaveDeliveryTime = 10 * time.Minute

// dialer returns the dialer of the device hidden service in use.
func (dc *Channel) dialer() DialFunc {
	dc.svcMu.Lock()
	defer dc.svcMu.Unlock()
	return dc.Dial
}

// Leave takes this device out of its network with its network password
// (keystore.UnlockedSlot.LeaveNetwork), publishes the device hidden
// service at the address of the new file device key, and delivers the
// leave notice to the former siblings in the background, with the
// former file device key, for at most LeaveDeliveryTime. done, if not
// nil, runs once the delivery ends, with how many former siblings
// acknowledged it out of how many.
func (dc *Channel) Leave(password string, done func(acked, total int)) error {
	l, err := dc.Session.LeaveNetwork(dc.KsPath, password)
	if err != nil {
		return err
	}
	a := dc.leaveNotice(l)
	l.Wipe()
	dc.answeredMu.Lock()
	dc.answered = nil
	dc.answeredMu.Unlock()
	dc.republish()
	dial := dc.dialer()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), LeaveDeliveryTime)
		defer cancel()
		acked := 0
		if a != nil && dial != nil {
			acked = podrevoke.DeliverSelfAlert(ctx, dial, a)
		}
		if done != nil {
			done(acked, len(l.Siblings))
		}
	}()
	return nil
}

// leaveNotice returns l as the device-channel delivery of its notice to
// every former sibling, signed in on the former file device key; nil if
// the message cannot be built.
func (dc *Channel) leaveNotice(l keystore.NetLeave) *keystore.PodSelfAlert {
	proof := l.Proof
	msg, err := json.Marshal(deviceMsg{Type: msgExit, Proof: &proof})
	if err != nil {
		return nil
	}
	a := &keystore.PodSelfAlert{
		Self:    l.Self,
		Msg:     msg,
		AckType: msgExitAck,
		Need:    len(l.Siblings),
	}
	a.Self.Priv = append(ed25519.PrivateKey(nil), l.Self.Priv...)
	a.Self.MLDSASeed = append([]byte(nil), l.Self.MLDSASeed...)
	for _, s := range l.Siblings {
		addr := ""
		if dc.AddressFromPub != nil {
			addr = dc.AddressFromPub(ed25519.PublicKey(s.Device.Sign.Ed))
		}
		a.Siblings = append(a.Siblings, keystore.PodSibling{Peer: peerOf(s), Address: addr})
	}
	return a
}

// republish publishes the device hidden service for the current file
// device key with Publish, serves it, and withdraws the previous one.
func (dc *Channel) republish() {
	if dc.Publish == nil {
		return
	}
	d, ok := dc.Session.Devices()
	if !ok {
		return
	}
	priv := d.DevicePrivKey()
	if priv == nil {
		return
	}
	dc.svcMu.Lock()
	ctx := dc.runCtx
	dc.svcMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	ln, dial := dc.Publish(ctx, priv)
	dc.svcMu.Lock()
	old := dc.ln
	dc.ln, dc.Dial = ln, dial
	dc.svcMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go dc.serve(ln)
}

// DetachedLine says that the device labelled label left the network:
// on its own (left), or removed by the other devices.
func DetachedLine(label string, left bool) string {
	if left {
		return fmt.Sprintf(i18n.T("devices.sibling_left"), label)
	}
	return fmt.Sprintf(i18n.T("tui.sibling_detached_remote"), label)
}

// NetLeaveOutcomeLine says how many former siblings received the leave
// notice out of total: all, none, or some, who relay it to the others.
func NetLeaveOutcomeLine(acked, total int) string {
	switch {
	case acked >= total:
		return i18n.T("devices.net_leave_delivered")
	case acked == 0:
		return i18n.T("devices.net_leave_none")
	}
	return fmt.Sprintf(i18n.T("devices.net_leave_partial"), acked, total)
}

// LeftLine is the question about former sibling l that left the network
// on its own: whether it was the user, since whoever holds a seized
// device with its network password can take it out.
func LeftLine(l keystore.LeftNetwork) string {
	name := leftName(l)
	return fmt.Sprintf(i18n.T("devices.net_left_ask"), name, l.At.Local().Format("2006-01-02 15:04"), name)
}

// LeftCosign is the answer "it was me" about former sibling l that left
// the network: the leave code shown on l's screen, checked against the
// one derived from its notice, closes the question.
func (dc *Channel) LeftCosign(l keystore.LeftNetwork) Cosign {
	name := leftName(l)
	return Cosign{
		Text:          LeftLine(l),
		Requester:     l.DeviceID,
		RequesterName: name,
		Prompt:        fmt.Sprintf(i18n.T("devices.net_left_code_prompt"), name),
		Check:         func(code string) error { return dc.Session.CheckLeftCode(dc.KsPath, l.DeviceID, code) },
		Confirm: func(string) (string, error) {
			if err := dc.Session.LeftDone(dc.KsPath, l.DeviceID); err != nil {
				return "", err
			}
			return fmt.Sprintf(i18n.T("devices.net_left_kept"), name), nil
		},
	}
}

// leftName is how former sibling l is named.
func leftName(l keystore.LeftNetwork) string {
	if l.Label != "" {
		return l.Label
	}
	return hex.EncodeToString(l.DeviceID)
}

// LeaveCodeLine shows this device's leave code, to type on a former
// sibling; where says where it is shown again.
func LeaveCodeLine(code, where string) string {
	return fmt.Sprintf(i18n.T("devices.net_leave_code"), code, where)
}
