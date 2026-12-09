// Package desktop is Bouncer Desktop's engine: profiles and the three modes
// a profile can run in (Local, Remote Client, Remote Zero-Trust), plus the
// Manager that switches between them. It has no GUI dependency, so the whole
// engine is tested headlessly; cmd/bouncer-desktop wraps it in a window.
package desktop

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// Mode is how a profile reaches its gateway.
type Mode string

const (
	ModeLocal     Mode = "local"     // embedded gwcp + gwd on loopback
	ModeRemote    Mode = "remote"    // remote gwcp --admin-key, reached with an admin token
	ModeZeroTrust Mode = "zerotrust" // remote ciphertext-only gwcp; admin.key stays here
)

// Profile is one saved connection. It holds no secrets: private keys and
// admin tokens live in the keystore under "<id>/<name>".
type Profile struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Mode           Mode   `json:"mode"`
	ServerURL      string `json:"server_url,omitempty"`  // remote and zerotrust
	ProxyURL       string `json:"proxy_url,omitempty"`   // local: advertised proxy (default http://127.0.0.1:8443)
	ReverseURL     string `json:"reverse_url,omitempty"` // local: advertised reverse/bootstrap URL
	ControlPub     string `json:"control_pub,omitempty"` // zerotrust: remote gwcp's control public key (base64), to create a bundle
	FavoriteFolder string `json:"favorite_folder,omitempty"`
	FavoriteBox    string `json:"favorite_box,omitempty"`
}

// Validate checks a profile before it is saved.
func (p Profile) Validate() error {
	if !gw.SlugRE.MatchString(p.ID) {
		return errors.New("profile id: lowercase letters, digits, . _ -")
	}
	switch p.Mode {
	case ModeLocal:
	case ModeRemote, ModeZeroTrust:
		if p.ServerURL == "" {
			return fmt.Errorf("%s profile needs a server URL", p.Mode)
		}
	default:
		return fmt.Errorf("unknown mode %q", p.Mode)
	}
	return nil
}

// Profiles is the JSON profile list in the user's config directory.
type Profiles struct {
	dir string
	mu  sync.Mutex
}

type profilesFile struct {
	Active   string    `json:"active,omitempty"`
	Profiles []Profile `json:"profiles"`
}

// OpenProfiles uses dir (for example ~/.config/bouncer) for profiles.json
// and each profile's non-secret state under profiles/<id>/.
func OpenProfiles(dir string) (*Profiles, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Profiles{dir: dir}, nil
}

// DefaultDir is the per-user config directory for Bouncer Desktop.
func DefaultDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "bouncer")
}

func (s *Profiles) path() string { return filepath.Join(s.dir, "profiles.json") }

// Dir returns (and creates) a profile's private state directory.
func (s *Profiles) Dir(id string) (string, error) {
	d := filepath.Join(s.dir, "profiles", id)
	return d, os.MkdirAll(d, 0o700)
}

func (s *Profiles) read() (profilesFile, error) {
	var f profilesFile
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(data, &f)
}

func (s *Profiles) write(f profilesFile) error {
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}

// List returns every profile and the active profile's id.
func (s *Profiles) List() ([]Profile, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return f.Profiles, f.Active, err
}

// Get returns one profile.
func (s *Profiles) Get(id string) (Profile, error) {
	list, _, err := s.List()
	if err != nil {
		return Profile{}, err
	}
	if i := slices.IndexFunc(list, func(p Profile) bool { return p.ID == id }); i >= 0 {
		return list[i], nil
	}
	return Profile{}, fmt.Errorf("unknown profile %q", id)
}

// Save adds or replaces a profile.
func (s *Profiles) Save(p Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Profiles = slices.DeleteFunc(f.Profiles, func(x Profile) bool { return x.ID == p.ID })
	f.Profiles = append(f.Profiles, p)
	slices.SortFunc(f.Profiles, func(a, b Profile) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return s.write(f)
}

// Delete removes a profile and its state directory. Keystore entries are
// the caller's to remove.
func (s *Profiles) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Profiles = slices.DeleteFunc(f.Profiles, func(x Profile) bool { return x.ID == id })
	if f.Active == id {
		f.Active = ""
	}
	if err := s.write(f); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(s.dir, "profiles", id))
}

// SetActive records which profile the app opens next time.
func (s *Profiles) SetActive(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Active = id
	return s.write(f)
}

// --- node key pins (Zero-Trust) -------------------------------------------------

// Pins records, on this device, each node's sealing key and the last bundle
// version signed here, as gwctl does. A bundle from the server whose node
// keys differ, or whose version went backwards, is refused, so a compromised
// control plane cannot get a secret sealed to its own key.
type Pins struct {
	Version int64             `json:"version"`
	Nodes   map[string]string `json:"nodes"` // node id → base64 X25519 public key
}

func (s *Profiles) pinsPath(id string) string {
	return filepath.Join(s.dir, "profiles", id, "pins.json")
}

// ReadPins loads a profile's pins (empty when none are saved yet).
func (s *Profiles) ReadPins(id string) (Pins, error) {
	p := Pins{Nodes: map[string]string{}}
	data, err := os.ReadFile(s.pinsPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	if p.Nodes == nil {
		p.Nodes = map[string]string{}
	}
	return p, nil
}

// WritePins saves a profile's pins.
func (s *Profiles) WritePins(id string, p Pins) error {
	if _, err := s.Dir(id); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.pinsPath(id), data, 0o600)
}

// Check verifies a bundle against the pins: no rollback, and every node
// already pinned still has its pinned key. New nodes are allowed only when
// trustNew is set (the user approved them).
func (p Pins) Check(b *gw.Bundle, trustNew bool) error {
	if b.Version < p.Version {
		return fmt.Errorf("bundle v%d is older than v%d, the last one signed here: refusing a rollback", b.Version, p.Version)
	}
	for _, n := range b.Nodes {
		pin, ok := p.Nodes[n.ID]
		if !ok {
			if !trustNew {
				return fmt.Errorf("node %s is not pinned on this device: approve its key first", n.ID)
			}
			continue
		}
		if pin != gw.B64.EncodeToString(n.PublicKey) {
			return fmt.Errorf("node %s's key in the bundle differs from the pinned key: refusing", n.ID)
		}
	}
	return nil
}

// From returns pins for exactly b's nodes at b's version.
func PinsFrom(b *gw.Bundle) Pins {
	p := Pins{Version: b.Version, Nodes: map[string]string{}}
	for _, n := range b.Nodes {
		p.Nodes[n.ID] = gw.B64.EncodeToString(n.PublicKey)
	}
	return p
}
