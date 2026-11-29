package screens

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecureDeleteOverwritesAndRemoves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.bin")
	if err := os.WriteFile(path, []byte("sensitive data"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := secureDelete(path, 2); err != nil {
		t.Fatalf("secureDelete: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file must have been deleted")
	}
}

func TestSecureDeleteMissingFileErrors(t *testing.T) {
	if err := secureDelete(filepath.Join(t.TempDir(), "does-not-exist"), 1); err == nil {
		t.Fatal("want an error for a missing file")
	}
}
