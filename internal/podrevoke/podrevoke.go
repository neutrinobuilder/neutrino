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

// Package podrevoke delivers the pre-generated rel_revoke of a rescue
// pod snapshot to every contact device, shared by the desktop pod
// process and the Android in-app pod.
package podrevoke

import (
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// DefaultLimit is how long delivery keeps retrying when the snapshot
// carries no limit of its own.
const DefaultLimit = 24 * time.Hour

// attemptTimeout bounds one knock POST, so a stalled circuit never
// holds a target past its next retry.
const attemptTimeout = 90 * time.Second

// Retry delays between attempts toward the same target: the first is
// short, each following one doubles up to the maximum.
var (
	firstRetryDelay = 2 * time.Second
	maxRetryDelay   = time.Minute
)

// DialFunc opens a connection toward a network address.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Limit is snap's retry limit, DefaultLimit when it carries none.
func Limit(snap keystore.PodSnapshot) time.Duration {
	if snap.RetryLimit > 0 {
		return snap.RetryLimit
	}
	return DefaultLimit
}

// Deliver sends every target's rel_revoke in parallel, retrying each
// one until its recipient's node answers the knock or ctx ends, and
// returns how many were delivered. Any HTTP answer counts as delivered:
// the recipient answers every knock the same way.
func Deliver(ctx context.Context, dial DialFunc, targets []keystore.PodRevokeTarget) int {
	httpCli := &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		delivered int
	)
	for _, target := range targets {
		wg.Add(1)
		go func(target keystore.PodRevokeTarget) {
			defer wg.Done()
			if deliverOne(ctx, httpCli, target) {
				mu.Lock()
				delivered++
				mu.Unlock()
			}
		}(target)
	}
	wg.Wait()
	return delivered
}

// knockBody is target's encrypted rel_revoke knock. No MLKEMPub or
// FromAddr: no reply is expected, the sending identity no longer exists.
func knockBody(target keystore.PodRevokeTarget) (string, bool) {
	if target.Address == "" || len(target.ContactIdentityPub) != ed25519.PublicKeySize || len(target.DHTag) == 0 {
		return "", false
	}
	var recipientMLKEMPub *mlkem.EncapsulationKey768
	if len(target.ContactMLKEMPub) > 0 {
		if ek, err := mlkem.NewEncapsulationKey768(target.ContactMLKEMPub); err == nil {
			recipientMLKEMPub = ek
		}
	}
	kp := shared.KnockPayload{
		Type:            "rel_revoke",
		FromUsername:    target.FromUsername,
		FromIdentityPub: target.FromIdentityPub,
		RelRevoke: &shared.RelRevokePayload{
			DevicePub:        target.DevicePub,
			IdentitySig:      target.IdentitySig,
			IdentitySigMLDSA: target.IdentitySigMLDSA,
			ContentSig:       target.ContentSig,
			ContentSigMLDSA:  target.ContentSigMLDSA,
		},
	}
	payload, err := shared.EncryptKnockWithTag(ed25519.PublicKey(target.ContactIdentityPub), recipientMLKEMPub, kp, target.DHTag)
	if err != nil {
		return "", false
	}
	return payload, true
}

// deliverOne posts target's knock until its node answers (true) or ctx
// ends (false).
func deliverOne(ctx context.Context, httpCli *http.Client, target keystore.PodRevokeTarget) bool {
	payload, ok := knockBody(target)
	if !ok {
		return false
	}
	url := "http://" + target.Address + "/knock"
	delay := firstRetryDelay
	for {
		if post(ctx, httpCli, url, payload) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay *= 2
		if delay > maxRetryDelay {
			delay = maxRetryDelay
		}
	}
}

// post sends one knock attempt: true if the node answered.
func post(ctx context.Context, httpCli *http.Client, url, payload string) bool {
	actx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(actx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := httpCli.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck
	resp.Body.Close()
	return true
}
