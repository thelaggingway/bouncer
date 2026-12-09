// Package keystore keeps Bouncer Desktop's private keys and remote admin
// tokens out of plain files: in the OS keychain (macOS Keychain, Linux
// Secret Service or KWallet, Windows Credential Manager) when there is one,
// or in a passphrase-encrypted file or memory for headless machines and tests.
package keystore

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

// ErrNotFound means the key has no stored value.
var ErrNotFound = errors.New("keystore: not found")

// Store holds named secret values. Keys look like "<profile>/<name>".
type Store interface {
	Get(key string) ([]byte, error)
	Set(key string, value []byte) error
	Delete(key string) error
}

// --- OS keychain ----------------------------------------------------------------

// Keyring stores values in the OS keychain under one service name.
type Keyring struct{ Service string }

// OS returns the OS keychain store for service.
func OS(service string) Keyring { return Keyring{Service: service} }

func (k Keyring) Get(key string) ([]byte, error) {
	v, err := keyring.Get(k.Service, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(v)
}

func (k Keyring) Set(key string, value []byte) error {
	return keyring.Set(k.Service, key, base64.StdEncoding.EncodeToString(value))
}

func (k Keyring) Delete(key string) error {
	err := keyring.Delete(k.Service, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// Available reports whether the OS keychain answers, by writing, reading
// and deleting a probe value.
func (k Keyring) Available() bool {
	const probe = "bouncer-desktop/probe"
	if k.Set(probe, []byte("ok")) != nil {
		return false
	}
	v, err := k.Get(probe)
	k.Delete(probe)
	return err == nil && string(v) == "ok"
}

// --- memory ---------------------------------------------------------------------

// Memory is an in-process store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{m: map[string][]byte{}} }

func (s *Memory) Get(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *Memory) Set(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte(nil), value...)
	return nil
}

func (s *Memory) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Keys lists the stored keys (tests use it to check what was kept).
func (s *Memory) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	return out
}

// --- encrypted file -------------------------------------------------------------

// File keeps every value in one file sealed with NaCl secretbox under a key
// derived from a passphrase with scrypt. It is for headless machines without
// a keychain; the passphrase must come from somewhere other than the disk.
type File struct {
	path string
	salt []byte
	key  [32]byte
	mu   sync.Mutex
	m    map[string][]byte
}

type fileFormat struct {
	Salt []byte `json:"salt"`
	Box  []byte `json:"box"` // nonce || secretbox(JSON map)
}

// OpenFile opens (or creates on first Set) an encrypted store at path.
func OpenFile(path, passphrase string) (*File, error) {
	if passphrase == "" {
		return nil, errors.New("keystore: a passphrase is required for the file store")
	}
	f := &File{path: path, m: map[string][]byte{}}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f.salt = make([]byte, 16)
		if _, err := rand.Read(f.salt); err != nil {
			return nil, err
		}
		return f, f.derive(passphrase)
	case err != nil:
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(data, &ff); err != nil || len(ff.Box) < 24 {
		return nil, errors.New("keystore: corrupt file")
	}
	f.salt = ff.Salt
	if err := f.derive(passphrase); err != nil {
		return nil, err
	}
	var nonce [24]byte
	copy(nonce[:], ff.Box)
	plain, ok := secretbox.Open(nil, ff.Box[24:], &nonce, &f.key)
	if !ok {
		return nil, errors.New("keystore: wrong passphrase")
	}
	if err := json.Unmarshal(plain, &f.m); err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	return f, nil
}

func (f *File) derive(passphrase string) error {
	k, err := scrypt.Key([]byte(passphrase), f.salt, 1<<15, 8, 1, 32)
	if err != nil {
		return err
	}
	copy(f.key[:], k)
	return nil
}

func (f *File) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[key]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (f *File) Set(key string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := maps.Clone(f.m)
	next[key] = append([]byte(nil), value...)
	if err := f.write(next); err != nil {
		return err
	}
	f.m = next
	return nil
}

func (f *File) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.m[key]; !ok {
		return nil
	}
	next := maps.Clone(f.m)
	delete(next, key)
	if err := f.write(next); err != nil {
		return err
	}
	f.m = next
	return nil
}

func (f *File) write(m map[string][]byte) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	data, err := json.Marshal(fileFormat{Salt: f.salt, Box: secretbox.Seal(nonce[:], plain, &nonce, &f.key)})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}
