package security

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"neutrino/androidapp/appstate"
	"testing"
	"time"

	"neutrino/internal/devicenet"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// ── applyRootRotate/applyRootRotateAck ─────────────────────────────────────

// TestDispatchRootRotateAckRemovesFromPendingAndFinalizes checks that an
// incoming root_rotate_ack removes the sender from
// Keystore.RootRotationPendingContacts, the finalization condition (no
// time limit).
func TestDispatchRootRotateAckRemovesFromPendingAndFinalizes(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub := bytes.Repeat([]byte{0x01}, ed25519.PublicKeySize)
	carolPub := bytes.Repeat([]byte{0x02}, ed25519.PublicKeySize)
	st.KS.RootRotationPendingContacts = [][]byte{bobPub, carolPub}

	Dispatch(t.Context(), st, shared.KnockPayload{
		Type: "root_rotate_ack", FromUsername: "bob", FromIdentityPub: bobPub,
	})

	if len(st.KS.RootRotationPendingContacts) != 1 || !bytes.Equal(st.KS.RootRotationPendingContacts[0], carolPub) {
		t.Errorf("RootRotationPendingContacts = %v, want only [carol]", st.KS.RootRotationPendingContacts)
	}
}

// ── device_sync round trip, own device to own device ──────────────────────

// TestApplyDeviceSyncSyncDataMergesContacts checks that a remote address
// book sync merges the received contacts into ours.
func TestApplyDeviceSyncSyncDataMergesContacts(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	syncData, err := buildDeviceSyncSyncPayloadForTest(t, st, bobPub)
	if err != nil {
		t.Fatalf("buildDeviceSyncSyncPayloadForTest: %v", err)
	}

	applyDeviceSync(st, shared.KnockPayload{
		Type: "device_sync", FromUsername: "alice-d2",
		DeviceSync: &shared.DeviceSyncPayload{SyncData: syncData},
	})

	if _, ok := st.KS.GetContactByPub(bobPub); !ok {
		t.Error("the contact received through device_sync must be in the address book after the merge")
	}
}

// TestApplyDeviceSyncAckMerges checks that a device_sync_ack carrying an
// address book back (two-way exchange of a sync we asked for) merges it,
// and never counts as a confirmation of a root rotation: that comes only
// from the device channel.
func TestApplyDeviceSyncAckMerges(t *testing.T) {
	st, _ := newTestState(t, "alice")
	deviceID := []byte("sibling-device-id-bytes")
	st.KS.RootRotationPendingDevices = [][]byte{deviceID, []byte("other-device")}

	bobPub, _, _ := ed25519.GenerateKey(rand.Reader)
	syncData, err := buildDeviceSyncSyncPayloadForTest(t, st, bobPub)
	if err != nil {
		t.Fatalf("buildDeviceSyncSyncPayloadForTest: %v", err)
	}

	applyDeviceSyncAck(st, shared.KnockPayload{
		Type: "device_sync_ack", FromUsername: "alice-d2", TargetDeviceID: deviceID,
		DeviceSync: &shared.DeviceSyncPayload{SyncData: syncData},
	})

	if len(st.KS.RootRotationPendingDevices) != 2 {
		t.Fatalf("RootRotationPendingDevices = %v, want both devices still pending", st.KS.RootRotationPendingDevices)
	}
	if _, ok := st.KS.GetContactByPub(bobPub); !ok {
		t.Error("the address book carried back by the ack must be merged")
	}
}

// buildDeviceSyncSyncPayloadForTest returns the device_sync data of a new
// device holding contactPub among its contacts, admitted as a sibling of
// st: identity data is taken only from a valid sibling.
func buildDeviceSyncSyncPayloadForTest(t *testing.T, st *appstate.State, contactPub []byte) ([]byte, error) {
	t.Helper()
	peer, _ := newTestState(t, "d2")
	peer.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: contactPub})
	entries, ok, err := peer.Session.SiblingSyncEntries()
	if err != nil || !ok {
		t.Fatalf("SiblingSyncEntries: ok=%v err=%v", ok, err)
	}
	if _, err := st.Session.EndorseSibling(st.KsPath, "test-network-password", entries[:1]); err != nil {
		t.Fatal(err)
	}
	return devicenet.DeviceSyncData(peer.Session)
}

// alwaysDialTransport ignores the requested address and always connects to
// the same local target, so Once() sees the test contact as online and
// goes on to the send branches without a real Tor/I2P network.
type alwaysDialTransport struct {
	fakeTransport
	target string
}

func (a *alwaysDialTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, a.target)
}

// decryptingKnockListener starts a raw TCP listener answering 202 to every
// POST /knock, decrypts the KnockEnvelope with myPriv and publishes each
// decrypted KnockPayload on out, to see WHAT Once() really sent.
func decryptingKnockListener(t *testing.T, peer *keystore.Keystore, out chan<- shared.KnockPayload) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body, _ := io.ReadAll(req.Body)
				io.WriteString(conn, "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n") //nolint:errcheck
				kp, _, err := peer.OpenKnock(body)
				if err != nil {
					return
				}
				select {
				case out <- kp:
				default:
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// drainKnocks collects the knock types received within a short window:
// Once() sends fire-and-forget on its own goroutines, with no completion
// signal to wait for.
func drainKnocks(ch <-chan shared.KnockPayload, window time.Duration) map[string]int {
	seen := make(map[string]int)
	deadline := time.After(window)
	for {
		select {
		case k := <-ch:
			seen[k.Type]++
		case <-deadline:
			return seen
		}
	}
}

func TestOnceSendsRootRotateAnnounce(t *testing.T) {
	st, _ := newTestState(t, "alice")
	bob, bobPub := newPeer(t, st)
	st.KS.AddContact(peerContact(t, bob, keystore.Contact{Username: "bob", IdentityPub: bobPub}))
	st.KS.RootRotationPendingContacts = [][]byte{bobPub}

	received := make(chan shared.KnockPayload, 16)
	target := decryptingKnockListener(t, bob, received)
	st.Transport = &alwaysDialTransport{target: target}

	Once(t.Context(), st)

	seen := drainKnocks(received, 500*time.Millisecond)
	if seen["root_rotate"] == 0 {
		t.Error("root_rotate must be sent to the contact still to confirm the new root")
	}
}

// newPeer returns a new identity bob that has st's identity among its
// contacts, from st's card.
func newPeer(t *testing.T, st *appstate.State) (*keystore.Keystore, []byte) {
	t.Helper()
	bob, err := keystore.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	card, err := st.KS.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	c, err := keystore.ContactFromCard("alice", "", card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bob.AddContact(c)
	return bob, bob.IdentityPubKey()
}

// peerContact returns c with peer's root and device graph, from its card.
func peerContact(t *testing.T, peer *keystore.Keystore, c keystore.Contact) keystore.Contact {
	t.Helper()
	card, err := peer.OwnCard()
	if err != nil {
		t.Fatal(err)
	}
	fromCard, err := keystore.ContactFromCard(c.Username, c.LocalName, card, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.ModelRoot, c.ModelGraph = fromCard.ModelRoot, fromCard.ModelGraph
	return c
}
