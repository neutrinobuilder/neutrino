package security

import "testing"

func TestDeviceIDHexShortTruncatesToLast8Hex(t *testing.T) {
	id := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	if got := DeviceIDHexShort(id); got != "01020304" {
		t.Errorf("DeviceIDHexShort = %q, want \"01020304\"", got)
	}
}

func TestDeviceIDHexShortShorterThan8IsUnchanged(t *testing.T) {
	if got := DeviceIDHexShort([]byte{0xab}); got != "ab" {
		t.Errorf("DeviceIDHexShort = %q, want \"ab\"", got)
	}
}
