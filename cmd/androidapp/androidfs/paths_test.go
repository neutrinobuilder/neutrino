package androidfs

import (
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
)

// fakeApp wraps a real fyne.App (to avoid implementing its whole, wide
// interface) overriding only Storage(): a standard trick to "fake" a Go
// interface via embedding, testing only the path privatePath actually
// uses (Storage().RootURI()).
type fakeApp struct {
	fyne.App
	storage fyne.Storage
}

func (f *fakeApp) Storage() fyne.Storage { return f.storage }

// fakeStorage overrides only RootURI(), no other fyne.Storage method is
// ever called by privatePath.
type fakeStorage struct {
	fyne.Storage
	root fyne.URI
}

func (f *fakeStorage) RootURI() fyne.URI { return f.root }

// fakeURI overrides only Path(), same principle, to simulate a URI with
// an empty path (impossible to get with storage.NewFileURI, which always
// normalizes to a non-empty path).
type fakeURI struct {
	fyne.URI
	path string
}

func (f *fakeURI) Path() string { return f.path }

func appWithRoot(root fyne.URI) fyne.App {
	return &fakeApp{App: test.NewApp(), storage: &fakeStorage{root: root}}
}

func TestKeystorePathJoinsRootAndFilename(t *testing.T) {
	dir := t.TempDir()
	a := appWithRoot(storage.NewFileURI(dir))

	got, err := KeystorePath(a)
	if err != nil {
		t.Fatalf("KeystorePath: %v", err)
	}
	want := filepath.Join(dir, "keystore.bin")
	if got != want {
		t.Fatalf("KeystorePath = %q, want %q", got, want)
	}
}

func TestConfigPathJoinsRootAndFilename(t *testing.T) {
	dir := t.TempDir()
	a := appWithRoot(storage.NewFileURI(dir))

	got, err := ConfigPath(a)
	if err != nil {
		t.Fatalf("ConfigPath: %v", err)
	}
	want := filepath.Join(dir, "config.json")
	if got != want {
		t.Fatalf("ConfigPath = %q, want %q", got, want)
	}
}

func TestKeystorePathAndConfigPathShareTheSameDirectory(t *testing.T) {
	dir := t.TempDir()
	a := appWithRoot(storage.NewFileURI(dir))

	ksPath, err := KeystorePath(a)
	if err != nil {
		t.Fatalf("KeystorePath: %v", err)
	}
	cfgPath, err := ConfigPath(a)
	if err != nil {
		t.Fatalf("ConfigPath: %v", err)
	}
	if filepath.Dir(ksPath) != filepath.Dir(cfgPath) {
		t.Fatalf("keystore and config do not share the directory: %q vs %q", ksPath, cfgPath)
	}
}

func TestPrivatePathCreatesMissingDirectory(t *testing.T) {
	parent := t.TempDir()
	missing := filepath.Join(parent, "does-not-exist-yet")
	a := appWithRoot(storage.NewFileURI(missing))

	if _, err := KeystorePath(a); err != nil {
		t.Fatalf("KeystorePath with a missing directory: %v", err)
	}
	fi, err := os.Stat(missing)
	if err != nil || !fi.IsDir() {
		t.Fatalf("KeystorePath did not create directory %q", missing)
	}
}

func TestPrivatePathErrorsOnNilStorageRoot(t *testing.T) {
	a := appWithRoot(nil)
	if _, err := KeystorePath(a); err == nil {
		t.Fatal("KeystorePath with a nil RootURI() returned no error, want one")
	}
}

func TestPrivatePathErrorsOnEmptyStorageRootPath(t *testing.T) {
	a := appWithRoot(&fakeURI{path: ""})
	if _, err := KeystorePath(a); err == nil {
		t.Fatal("KeystorePath with an empty path returned no error, want one")
	}
}
