package security

import (
	"context"
	"errors"
	"testing"
	"time"

	"neutrino/internal/keystore"
)

func TestSetDeviceLabelPersists(t *testing.T) {
	st, pwd := newTestState(t, "alice")

	if err := SetDeviceLabel(st, "my-phone"); err != nil {
		t.Fatalf("SetDeviceLabel: %v", err)
	}
	if st.KS.DeviceLabel != "my-phone" {
		t.Errorf("DeviceLabel = %q, want \"my-phone\"", st.KS.DeviceLabel)
	}

	reloaded := reloadTestIdentity(t, st, pwd)
	if reloaded.DeviceLabel != "my-phone" {
		t.Error("the device label must be stored on disk")
	}
}

// TestRunIndoorSyncReturnsOnContextTimeout covers only the wiring
// (myPayload built from the current st.KS, error of indoor.RunSync passed
// through), not the UDP discovery protocol, which internal/indoor tests. A
// context already expired must give a quick error, not a wait until
// indoor.SyncWindow (~60s).
func TestRunIndoorSyncReturnsOnContextTimeout(t *testing.T) {
	st, _ := newTestState(t, "alice")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	err := RunIndoorSync(ctx, st, "test-network-password")
	if err == nil {
		t.Fatal("want an error when the context expires before a peer is found")
	}
}

// TestRunIndoorSyncWrongNetPassword: on a real identity a wrong device
// network password stops the sync before any exchange.
func TestRunIndoorSyncWrongNetPassword(t *testing.T) {
	st, _ := newTestState(t, "alice")
	err := RunIndoorSync(t.Context(), st, "wrong")
	if !errors.Is(err, keystore.ErrNetPassword) {
		t.Fatalf("err = %v, want ErrNetPassword", err)
	}
}
