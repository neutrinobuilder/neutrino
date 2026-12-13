// Package knock sends encrypted knocks to a peer's POST /knock endpoint,
// the same protocol the desktop TUI uses for invites.
package knock

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

// sendWindow, if non-zero, replaces Send's retry window
// (invite_queue_timeout) in tests.
var sendWindow time.Duration

// Sealer seals a knock for the device at an address of an identity
// (keystore.Keystore.SealKnockTo).
type Sealer func(recipientPub ed25519.PublicKey, addr string, kp shared.KnockPayload) (string, error)

// maxRetryDelay caps the doubling backoff between attempts.
const maxRetryDelay = 30 * time.Second

// Send seals payload through seal for the device at targetAddr of
// targetIdentityPub (keystore.Keystore.SealKnockTo) and POSTs it to
// http://targetAddr/knock on a dialer isolated per token (normally the
// groupID). It retries with backoff (knock_retry_delay, doubling, capped
// at maxRetryDelay) until the knock is accepted, ctx ends or
// invite_queue_timeout passes: right after a start, or with a slow
// network, the peer may take minutes to become reachable (on I2P a
// destination lookup right after the router starts fails at once
// instead of waiting), so a fixed number of attempts can run out first.
// Used for the knocks of the invite/group lifecycle: invite, recall,
// reinvite, add member, decline.
func Send(ctx context.Context, tr transport.Transport, token, targetAddr string, targetIdentityPub ed25519.PublicKey, seal Sealer, payload shared.KnockPayload) error {
	window := knockCfg.InviteQueueTimeoutDuration()
	if sendWindow > 0 {
		window = sendWindow
	}
	return send(ctx, tr, token, targetAddr, targetIdentityPub, seal, payload, time.Now().Add(window))
}

// SendOnce is Send with a single attempt, for a knock repeated anyway by
// its caller (wake).
func SendOnce(ctx context.Context, tr transport.Transport, token, targetAddr string, targetIdentityPub ed25519.PublicKey, seal Sealer, payload shared.KnockPayload) error {
	return send(ctx, tr, token, targetAddr, targetIdentityPub, seal, payload, time.Time{})
}

// PostSealed POSTs an already sealed knock body to http://addr/knock on
// dial, retrying with backoff (knock_retry_delay, doubling, capped at
// maxRetryDelay) until the knock is accepted, ctx ends or
// invite_queue_timeout passes. Used for the member_danger knock, sealed
// to a room member's device: right after a revocation the circuit to that
// device may not be ready yet.
func PostSealed(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr, body string) error {
	window := knockCfg.InviteQueueTimeoutDuration()
	if sendWindow > 0 {
		window = sendWindow
	}
	httpCli := &http.Client{
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:   knockCfg.KnockHttpTimeoutDuration(),
	}
	return postUntil(ctx, httpCli, "http://"+addr+"/knock", body, knockCfg.KnockRetryDelayDuration(), time.Now().Add(window))
}

func send(ctx context.Context, tr transport.Transport, token, targetAddr string, targetIdentityPub ed25519.PublicKey, seal Sealer, payload shared.KnockPayload, deadline time.Time) error {
	armored, err := seal(targetIdentityPub, targetAddr, payload)
	if err != nil {
		return fmt.Errorf("knock seal: %w", err)
	}

	dial, err := tr.DialerForToken(ctx, token)
	if err != nil {
		return fmt.Errorf("isolated dialer: %w", err)
	}
	httpCli := &http.Client{
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:   knockCfg.InviteTimeoutDuration(),
	}
	return postUntil(ctx, httpCli, "http://"+targetAddr+"/knock", armored, knockCfg.KnockRetryDelayDuration(), deadline)
}

// postUntil POSTs payload to url, retrying with backoff (retryDelay,
// doubling, capped at maxRetryDelay) until the knock is accepted, ctx
// ends or deadline passes.
func postUntil(ctx context.Context, httpCli *http.Client, url, payload string, retryDelay time.Duration, deadline time.Time) error {
	for {
		resp, err := httpCli.Post(url, "text/plain", strings.NewReader(payload))
		if err == nil {
			ok := resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK
			resp.Body.Close()
			if ok {
				return nil
			}
			err = fmt.Errorf("knock rejected (HTTP %d)", resp.StatusCode)
		}
		wait := min(retryDelay, time.Until(deadline))
		if wait <= 0 {
			return fmt.Errorf("knock: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		retryDelay = min(retryDelay*2, maxRetryDelay)
	}
}
