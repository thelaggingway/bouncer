package gw

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/nacl/box"
)

var b64url = base64.RawURLEncoding

// B64 is the encoding for keys on the command line and in key files.
var B64 = base64.StdEncoding

// GenerateNodeKey creates a node's X25519 sealing key pair.
func GenerateNodeKey() (pub, priv *[32]byte, err error) { return box.GenerateKey(rand.Reader) }

// Seal encrypts a secret value to a node's public key (NaCl sealed box, the
// same construction as PyNaCl's SealedBox used by Phase 1).
func Seal(value []byte, pub *[32]byte) ([]byte, error) {
	return box.SealAnonymous(nil, value, pub, rand.Reader)
}

// Unseal decrypts a value sealed to this node.
func Unseal(sealed []byte, pub, priv *[32]byte) ([]byte, error) {
	out, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return nil, errors.New("cannot unseal: sealed to another key")
	}
	return out, nil
}

// ReadKeyFile reads a base64 key file of exactly n raw bytes.
func ReadKeyFile(path string, n int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeKey(strings.TrimSpace(string(data)), n)
}

// DecodeKey decodes a base64 key of exactly n bytes.
func DecodeKey(s string, n int) ([]byte, error) {
	k, err := B64.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != n {
		return nil, fmt.Errorf("expected a base64 key of %d bytes", n)
	}
	return k, nil
}

// WriteKeyFile writes a base64 key readable only by its owner. It refuses to
// overwrite an existing key.
func WriteKeyFile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(B64.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadSigningKey reads an Ed25519 private key stored as its 32-byte seed.
func ReadSigningKey(path string) (ed25519.PrivateKey, error) {
	seed, err := ReadKeyFile(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ReadNodeKey reads a node's X25519 private key and derives its public key.
func ReadNodeKey(path string) (pub, priv *[32]byte, err error) {
	k, err := ReadKeyFile(path, 32)
	if err != nil {
		return nil, nil, err
	}
	priv = new([32]byte)
	copy(priv[:], k)
	pub = new([32]byte)
	curve25519Base(pub, priv)
	return pub, priv, nil
}
