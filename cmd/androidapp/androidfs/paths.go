// Package androidfs resolves the app's storage paths on Fyne's private
// sandbox, NEVER keystore.DefaultPath()/os.UserConfigDir(): on Android
// there's no guarantee that resolution produces a directory writable from
// the APK sandbox, while fyne.App.Storage().RootURI() is always the app's
// private directory, real and writable on every platform Fyne supports
// (including desktop).
package androidfs

import (
	"errors"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
)

// KeystorePath returns the keystore file's path in the app's private
// storage, creating the directory if it doesn't exist yet.
func KeystorePath(a fyne.App) (string, error) {
	return privatePath(a, "keystore.bin")
}

// ConfigPath returns config.json's path in the app's private storage:
// the same directory as the keystore, the same file/format read by
// internal/config.Load/Save on desktop (configPath(ksPath) in
// cmd/main.go: filepath.Dir(ksPath)/config.json).
func ConfigPath(a fyne.App) (string, error) {
	return privatePath(a, "config.json")
}

// BridgesPath returns tor_bridges's path in the app's private storage:
// the same directory as keystore.bin/config.json, the same filename read
// by internal/tornode.LoadBridgeFile on desktop (bridgesPath(ksPath) in
// cmd/main.go: filepath.Dir(ksPath)/tor_bridges).
func BridgesPath(a fyne.App) (string, error) {
	return privatePath(a, "tor_bridges")
}

// WipeDirFiles lists every regular file present directly in the app's
// private directory (non-recursive: Neutrino never creates
// subdirectories there), equivalent of secureWipeDirFiles (cmd/main.go),
// used by every Android nuke variant (BuildNuke, nukeExpress, duress in
// unlock.go) so it doesn't limit
// itself to keystore.bin by name: config.json and tor_bridges also live
// in the same directory, plus any future file with the same need, all
// of them must be overwritten like the keystore itself, never left on
// disk in the clear. Every nuke variant must also delete config.json.
func WipeDirFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		paths = append(paths, filepath.Join(dir, entry.Name()))
	}
	return paths, nil
}

func privatePath(a fyne.App, name string) (string, error) {
	uri := a.Storage().RootURI()
	if uri == nil {
		return "", errors.New("storage root not available")
	}
	dir := uri.Path()
	if dir == "" {
		return "", errors.New("empty storage path")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}
