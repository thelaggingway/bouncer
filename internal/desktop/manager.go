package desktop

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
)

// Manager runs at most one profile at a time. Switching closes the previous
// engine (listeners, pollers, node) before the next one starts, so ports such
// as 127.0.0.1:8443 are free again.
type Manager struct {
	opts Options
	mu   sync.Mutex
	cur  Engine
}

// NewManager returns a manager with nothing running.
func NewManager(o Options) *Manager { return &Manager{opts: o} }

// Profiles is the profile store.
func (m *Manager) Profiles() *Profiles { return m.opts.Profiles }

// Options returns the options engines start with.
func (m *Manager) Options() Options { return m.opts }

// Start starts the engine for p's mode.
func Start(p Profile, o Options) (Engine, error) {
	switch p.Mode {
	case ModeLocal:
		return StartLocal(p, o)
	case ModeRemote:
		return StartRemote(p, o)
	case ModeZeroTrust:
		return StartZeroTrust(p, o)
	}
	return nil, fmt.Errorf("unknown mode %q", p.Mode)
}

// Switch stops the running profile and starts id, recording it as active.
func (m *Manager) Switch(id string) (Engine, error) {
	p, err := m.opts.Profiles.Get(id)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil {
		err := m.cur.Close()
		m.cur = nil
		if err != nil {
			m.opts.log().Warn("closing previous profile", "err", err)
		}
	}
	e, err := Start(p, m.opts)
	if err != nil {
		return nil, err
	}
	m.cur = e
	return e, m.opts.Profiles.SetActive(id)
}

// Active is the running engine, or nil.
func (m *Manager) Active() Engine {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur
}

// ErrNoProfile means no profile is running.
var ErrNoProfile = errors.New("no profile is running")

// QuickMint mints a token for the active profile's favorite folder and box.
func (m *Manager) QuickMint(ctx context.Context, ttl time.Duration) (Minted, error) {
	e := m.Active()
	if e == nil {
		return Minted{}, ErrNoProfile
	}
	p := e.Profile()
	if p.FavoriteFolder == "" {
		return Minted{}, errors.New("set a favorite folder for this profile first")
	}
	if ttl == 0 {
		ttl = time.Hour
	}
	return e.Mint(ctx, p.FavoriteFolder, defaultStr(p.FavoriteBox, "desktop"), ttl)
}

// KillSwitch revokes every live token of the active profile.
func (m *Manager) KillSwitch(ctx context.Context) (int, error) {
	e := m.Active()
	if e == nil {
		return 0, ErrNoProfile
	}
	return e.KillSwitch(ctx)
}

// Extend and Revoke act on the active profile.
func (m *Manager) Extend(ctx context.Context, id string, add time.Duration) (cp.TokenRecord, error) {
	e := m.Active()
	if e == nil {
		return cp.TokenRecord{}, ErrNoProfile
	}
	return e.Extend(ctx, id, add)
}

func (m *Manager) Revoke(ctx context.Context, req cp.RevokeRequest, on bool) error {
	e := m.Active()
	if e == nil {
		return ErrNoProfile
	}
	return e.Revoke(ctx, req, on)
}

// Status is the active profile's health.
func (m *Manager) Status() (Status, bool) {
	e := m.Active()
	if e == nil {
		return Status{}, false
	}
	return e.Status(), true
}

// Close stops the running profile.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur == nil {
		return nil
	}
	err := m.cur.Close()
	m.cur = nil
	return err
}
