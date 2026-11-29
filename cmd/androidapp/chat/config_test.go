package chat

import (
	"testing"

	"neutrino/internal/config"
)

// TestSetFileTransferConfigUpdatesGetters checks that SetFileTransferConfig
// reaches the getters: a broken link would be silent (no type error, the
// values would just stay at their defaults).
func TestSetFileTransferConfigUpdatesGetters(t *testing.T) {
	defer SetFileTransferConfig(config.Default())

	cfg := config.Default()
	cfg.FileTransferMaxSizeMiB = 7
	cfg.StrongCompressionEnabled = false
	SetFileTransferConfig(cfg)

	if got := FileTransferMaxSizeMiB(); got != 7 {
		t.Errorf("FileTransferMaxSizeMiB() = %d, want 7", got)
	}
	if got := StrongCompressionDefault(); got != false {
		t.Errorf("StrongCompressionDefault() = %v, want false", got)
	}
}

func TestFileTransferMaxSizeMiBDefaultsWithoutSetFileTransferConfig(t *testing.T) {
	defer SetFileTransferConfig(config.Default())
	SetFileTransferConfig(config.Config{}) // simulates an empty or never loaded config.json

	if got := FileTransferMaxSizeMiB(); got != config.Default().FileTransferMaxSizeMiB {
		t.Errorf("FileTransferMaxSizeMiB() = %d, want the default %d", got, config.Default().FileTransferMaxSizeMiB)
	}
}
