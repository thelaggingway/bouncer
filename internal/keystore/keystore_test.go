package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFile checks the headless store round-trips across reopen, refuses a
// wrong passphrase, and never writes a value in the clear.
func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.enc")
	const value = "FAKE-admin-seed-0123456789abcdef"
	f, err := OpenFile(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("p/admin.key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	if err := f.Set("p/admin.key", []byte(value)); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("p/other", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("p/other"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), value) || strings.Contains(string(raw), "admin.key") {
		t.Fatal("file holds plaintext")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}

	g, err := OpenFile(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := g.Get("p/admin.key"); err != nil || string(v) != value {
		t.Fatalf("reopen: %q %v", v, err)
	}
	if _, err := g.Get("p/other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted key survived: %v", err)
	}
	if _, err := OpenFile(path, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}
