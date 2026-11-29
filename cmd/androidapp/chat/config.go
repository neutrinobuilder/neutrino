package chat

import (
	"sync/atomic"
	"time"

	"neutrino/internal/config"
)

// fileCfgPtr holds the file transfer parameters set from Advanced
// settings. A package variable rather than a field of appstate.State
// because appstate imports chat (the opposite import would be a cycle). In
// production SetFileTransferConfig is called once by netboot.Start, BEFORE
// any goroutine that sends or receives a file; in the package's tests a
// background goroutine started by one test (e.g. startSendingChunks, never
// awaited) may still read it while a LATER test calls
// SetFileTransferConfig. atomic.Pointer gives each read a consistent value
// (never a half-written Config) without an explicit mutex.
var fileCfgPtr atomic.Pointer[config.Config]

func init() {
	d := config.Default()
	fileCfgPtr.Store(&d)
}

// fileCfg returns the current configuration: every reader calls it instead
// of keeping a local copy, so a later SetFileTransferConfig is seen at
// once.
func fileCfg() config.Config {
	return *fileCfgPtr.Load()
}

// RoomMaxLines is how many lines a room keeps (room_max_lines), the
// oldest dropped first.
func RoomMaxLines() int {
	if n := fileCfg().RoomMaxLines; n > 0 {
		return n
	}
	return config.Default().RoomMaxLines
}

// SetFileTransferConfig applies the session's settings (keystore encrypted
// settings section, netboot.ApplySettings) to the file transfer parameters,
// as the desktop passes cfg.FileWarp.../cfg.FileSlow... to TUIParams.
func SetFileTransferConfig(cfg config.Config) {
	fileCfgPtr.Store(&cfg)
}

// FileTransferMaxSizeMiB exposes the configured limit (MiB), used by
// screens.startSendFileFlow to refuse a file that is too large BEFORE any
// costly work (compression, encryption), as onFileChosenForSend in tui.go.
func FileTransferMaxSizeMiB() int {
	return fileCfg().FileTransferMaxSizeMiBOrDefault()
}

// StrongCompressionDefault exposes the default state of the compression
// checkbox in the send preset popup (screens/filetransfer.go): the user
// can still turn it off for a single send, as on desktop where
// strong_compression_enabled is only the global default.
func StrongCompressionDefault() bool {
	return fileCfg().StrongCompressionEnabled
}

// SenderKeyRotationInterval exposes sender_key_interval, used by the
// per-room periodic sender_key rotation ticker (roomstate.go), the Android
// equivalent of tea.Tick(m.senderKeyInterval, ...) on desktop.
func SenderKeyRotationInterval() time.Duration {
	return fileCfg().SenderKeyDuration()
}

// PendingSlotLimit/MessageRetryDelay/PendingEscalationAge expose the
// reliable delivery parameters, applied to the Client with
// SetPendingLimits right after client.New (roomconnect.go). Same principle
// as SetFileTransferConfig above: a package variable set once at start.
func PendingSlotLimit() int {
	return fileCfg().PendingSlotLimitOrDefault()
}

func MessageRetryDelay() time.Duration {
	return fileCfg().MessageRetryDelayDuration()
}

func PendingEscalationAge() time.Duration {
	return fileCfg().PendingEscalationAgeDuration()
}

// MessageTTL exposes the settings' message_ttl: applied with
// SetPendingLimits like the three values above.
func MessageTTL() time.Duration {
	return fileCfg().MessageTTLDuration()
}

// SenderKeyMessageBudget exposes the count criterion (K messages per
// generation), checked after every successful send, at the same point as
// the desktop (tui.go sendMessage).
func SenderKeyMessageBudget() int {
	return fileCfg().SenderKeyMessageBudgetOrDefault()
}
