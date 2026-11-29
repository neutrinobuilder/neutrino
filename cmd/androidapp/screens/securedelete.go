package screens

import (
	"crypto/rand"
	"errors"
	"io"
	"os"

	"neutrino/internal/i18n"
)

// secureDelete overwrites path with random data for "passes" rounds before
// removing it, as secureDelete in cmd/main.go (not exported from there).
// Uses the same "nuke.*" i18n keys as the desktop.
func secureDelete(path string, passes int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	size := info.Size()

	if size > 0 {
		const chunk = 64 * 1024
		buf := make([]byte, chunk)
		for pass := range passes {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return errors.New(i18n.T("nuke.err_seek_pass", pass+1, err))
			}
			remaining := size
			for remaining > 0 {
				n := min(int64(len(buf)), remaining)
				if _, err := rand.Read(buf[:n]); err != nil {
					f.Close()
					return errors.New(i18n.T("nuke.err_rand", err))
				}
				if _, err := f.Write(buf[:n]); err != nil {
					f.Close()
					return errors.New(i18n.T("nuke.err_write", err))
				}
				remaining -= n
			}
			if err := f.Sync(); err != nil {
				f.Close()
				return errors.New(i18n.T("nuke.err_sync_pass", pass+1, err))
			}
		}
	}
	f.Close()
	return os.Remove(path)
}
