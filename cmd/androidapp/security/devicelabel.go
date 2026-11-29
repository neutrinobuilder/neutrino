package security

import "encoding/hex"

// DeviceIDHexShort returns the last 8 hex digits of a DeviceID, a compact
// label for a device record with no Label.
func DeviceIDHexShort(deviceID []byte) string {
	h := hex.EncodeToString(deviceID)
	if len(h) > 8 {
		h = h[len(h)-8:]
	}
	return h
}
