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

package keystore

import (
	"time"

	"neutrino/internal/devchan"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// KnockTarget is one device toward which a knock already sealed must be
// delivered: its address and the knock. Nothing in it decrypts or
// impersonates anything: the knock is sealed to that one device. The
// rescue pod gets the ones carrying this device's revocation, sealed by
// the parent while it still held the device key.
type KnockTarget struct {
	Address string `json:"address"`
	Knock   string `json:"knock"`
}

// PodSnapshot is everything the pod needs, assembled by the parent
// process while it still holds every key, passed to the spawned pod
// ONLY via stdin/pipe (never argv/env, which other processes can read).
// Deliberately contains no private key of any kind.
type PodSnapshot struct {
	// ProxyAddr is the parent's local proxy/bridge address to reach the
	// network in NetKind, Tor's SOCKS5 "host:port" (tornode.Node.SocksAddr)
	// for KindTor, i2pd's SAM bridge "host:port" (i2pnode.Node.SAMAddr)
	// for KindI2P. Empty = cold bootstrap (no live network inherited).
	ProxyAddr string         `json:"proxy_addr,omitempty"`
	NetKind   transport.Kind `json:"net_kind"`
	Targets   []KnockTarget  `json:"targets,omitempty"`

	// RetryLimit is how long the pod keeps retrying the targets not yet
	// reached (setting revoke_retry_limit).
	RetryLimit time.Duration `json:"retry_limit,omitempty"`

	// SelfAlert, when set, is this device's self-alert for its siblings,
	// delivered by the pod with the same retries as the targets.
	SelfAlert *PodSelfAlert `json:"self_alert,omitempty"`
}

// PodSelfAlert is a self-alert the pod delivers to the siblings over the
// device channel: it needs the file-level device key, which the pod
// wipes once Need siblings acknowledged the alert or the retry limit
// passed. A sibling that acknowledges relays the alert to the others;
// with as many acknowledgements as the network threshold at least one
// comes from a sibling not in an attacker's hands.
type PodSelfAlert struct {
	Self     devchan.Self `json:"self"`
	Siblings []PodSibling `json:"siblings"`
	// Msg is the device-channel message carrying the alert, AckType the
	// type of the reply that acknowledges it.
	Msg     []byte `json:"msg"`
	AckType string `json:"ack_type"`
	// Need is how many distinct siblings must acknowledge it: the
	// network threshold, or every sibling when they are fewer.
	Need int `json:"need"`
}

// PodSibling is a sibling the pod reaches: its identity on the device
// channel and its network address.
type PodSibling struct {
	Peer    devchan.Peer `json:"peer"`
	Address string       `json:"address"`
}

// Wipe overwrites the file-level device key a carries.
func (a *PodSelfAlert) Wipe() {
	clear(a.Self.Priv)
	clear(a.Self.MLDSASeed)
}

// NetThreshold returns the network threshold of the sibling network as
// this device holds it now.
func (u *UnlockedSlot) NetThreshold() int {
	d, ok := u.Devices()
	if !ok {
		return 0
	}
	return d.netThreshold()
}

// BuildPodSnapshot builds the pod's payload: for every identity, this
// device revokes itself in the identity's own graph (RevokeSelf), and for
// every device of every contact still valid in the contact's graph a
// graph_news knock, carrying that revocation, sealed to that device. Pure
// data assembly, no network call, no process spawned.
func BuildPodSnapshot(identities []*Keystore, proxyAddr string, netKind transport.Kind, retryLimit time.Duration) PodSnapshot {
	snap := PodSnapshot{ProxyAddr: proxyAddr, NetKind: netKind, RetryLimit: retryLimit}
	for _, ks := range identities {
		if ks == nil || ks.RevokeSelf() != nil {
			continue
		}
		snap.Targets = append(snap.Targets, ks.GraphNewsTargets()...)
	}
	return snap
}

// GraphNewsTargets returns a graph_news knock, carrying the news of the
// own graph, for every device of every contact not revoked in the
// contact's graph.
func (ks *Keystore) GraphNewsTargets() []KnockTarget {
	var out []KnockTarget
	for _, t := range ks.contactDeviceTargets() {
		knock, err := ks.SealKnockTo(t.pub, t.addr, shared.KnockPayload{Type: "graph_news", FromUsername: ks.Username, FromIdentityPub: ks.IdentityPubKey()})
		if err != nil {
			continue
		}
		out = append(out, KnockTarget{Address: t.addr, Knock: knock})
	}
	return out
}

// deviceTarget is one device of a contact: the contact's identity key
// and the device's address.
type deviceTarget struct {
	pub  []byte
	addr string
}

// contactDeviceTargets returns every device of every contact that is not
// revoked in the contact's graph.
func (ks *Keystore) contactDeviceTargets() []deviceTarget {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	now := time.Now().UTC().Unix()
	var out []deviceTarget
	for _, c := range ks.Contacts {
		if c.ModelGraph == nil || len(c.IdentityPub) != 32 {
			continue
		}
		for id, st := range c.ModelGraph.States(now) {
			if st == keymodel.Revoked {
				continue
			}
			if p, ok := c.ModelGraph.Device(id); ok {
				out = append(out, deviceTarget{pub: append([]byte(nil), c.IdentityPub...), addr: ks.deviceAddressLocked(p)})
			}
		}
	}
	return out
}

// RevokeSelf adds to the own graph this device's revocation of itself,
// signed with its key for the identity: from the next knock carrying the
// graph's news, its contacts and siblings hold it revoked.
func (ks *Keystore) RevokeSelf() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	root, err := ks.rootPubLocked()
	if err != nil {
		return err
	}
	me, err := keymodel.DeviceKeyFromBytes(ks.ModelDeviceKey)
	if err != nil {
		return err
	}
	if ks.ModelGraph == nil {
		return ErrNoModelDevice
	}
	g := ks.ModelGraph.Clone()
	if g == nil {
		return ErrNoModelDevice
	}
	if err := g.AddSelfRevocation(keymodel.NewSelfRevocation(root.ID(), me)); err != nil && err != keymodel.ErrDuplicate {
		return err
	}
	ks.ModelGraph = g
	return nil
}

// ApplyOwnNews applies news to the own graph and reports whether it
// changed.
func (ks *Keystore) ApplyOwnNews(news keymodel.News) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph == nil {
		return false
	}
	g := ks.ModelGraph.Clone()
	if g == nil || !g.ApplyNews(news) {
		return false
	}
	ks.ModelGraph = g
	return true
}
