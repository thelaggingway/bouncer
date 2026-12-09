package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/keystore"
)

// Engine is one running profile.
type Engine interface {
	Profile() Profile
	// URL is the one-time address the desktop window opens for the web UI.
	URL() string
	Status() Status
	Mint(ctx context.Context, folder, box string, ttl time.Duration) (Minted, error)
	Extend(ctx context.Context, tokenID string, add time.Duration) (cp.TokenRecord, error)
	Revoke(ctx context.Context, req cp.RevokeRequest, on bool) error
	// KillSwitch revokes every live token and returns how many.
	KillSwitch(ctx context.Context) (int, error)
	Close() error
}

// Minted is a freshly minted box token. Token is shown once.
type Minted struct {
	Token   string         `json:"token"`
	Record  cp.TokenRecord `json:"record"`
	InitCmd string         `json:"init_cmd"`
}

// Options are shared by every engine.
type Options struct {
	Profiles     *Profiles
	Keys         keystore.Store
	Notify       func(Alarm)   // native notification for each new alarm
	PollInterval time.Duration // status and alarm polling (default 10s)
	HTTPClient   *http.Client  // to remote control planes (default 30s timeout)
	Log          *slog.Logger
	Local        LocalOptions
}

func (o *Options) log() *slog.Logger {
	if o.Log == nil {
		return slog.Default()
	}
	return o.Log
}

// base is the part every mode shares: the UI listener, the admin API client
// (runtime actions) and the alarm poller.
type base struct {
	profile Profile
	api     *adminClient
	ui      *uiServer
	poll    *poller
}

func (b *base) Profile() Profile { return b.profile }
func (b *base) URL() string      { return b.ui.URL() }
func (b *base) Status() Status   { return b.poll.Status() }

func (b *base) Mint(ctx context.Context, folder, box string, ttl time.Duration) (Minted, error) {
	tok, rec, err := b.api.mint(ctx, cp.MintRequest{Project: folder, Box: box, TTLSeconds: int64(ttl.Seconds())})
	if err != nil {
		return Minted{}, err
	}
	m := Minted{Token: tok, Record: rec}
	if signed, err := b.api.bundle(ctx); err == nil && signed != nil {
		if bun, err := unverifiedBundle(signed); err == nil {
			m.InitCmd = initCommand(bun, tok)
		}
	}
	return m, nil
}

func (b *base) Extend(ctx context.Context, id string, add time.Duration) (cp.TokenRecord, error) {
	return b.api.extend(ctx, id, add)
}

func (b *base) Revoke(ctx context.Context, req cp.RevokeRequest, on bool) error {
	defer b.poll.Poke()
	return b.api.revoke(ctx, req, on)
}

func (b *base) KillSwitch(ctx context.Context) (int, error) {
	defer b.poll.Poke()
	return b.api.killAll(ctx)
}

func (b *base) close() {
	if b.poll != nil {
		b.poll.stop()
	}
	if b.ui != nil {
		b.ui.close()
	}
	if b.api != nil {
		b.api.http.CloseIdleConnections()
	}
}

// --- keystore helpers -----------------------------------------------------------

func keyName(profile, name string) string { return profile + "/" + name }

// signingKey loads an Ed25519 key (stored as its seed), creating it if absent
// and create is set.
func signingKey(ks keystore.Store, profile, name string, create bool) (ed25519.PrivateKey, error) {
	seed, err := ks.Get(keyName(profile, name))
	switch {
	case err == nil:
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: stored key has the wrong size", name)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	case !errors.Is(err, keystore.ErrNotFound) || !create:
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := ks.Set(keyName(profile, name), priv.Seed()); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return priv, nil
}

// ImportAdminKey stores an existing admin key (its 32-byte seed) for a
// Zero-Trust profile, for example one made with `gwctl admin keygen`.
func ImportAdminKey(ks keystore.Store, profile string, seed []byte) error {
	if len(seed) != ed25519.SeedSize {
		return errors.New("admin key: expected a 32-byte seed")
	}
	return ks.Set(keyName(profile, "admin.key"), seed)
}

// SetAdminToken stores a Remote or Zero-Trust profile's bearer token.
func SetAdminToken(ks keystore.Store, profile, token string) error {
	return ks.Set(keyName(profile, "admin-token"), []byte(token))
}

func adminToken(ks keystore.Store, profile string) (string, error) {
	v, err := ks.Get(keyName(profile, "admin-token"))
	if errors.Is(err, keystore.ErrNotFound) {
		return "", nil // ambient identity, e.g. tailscale serve in front
	}
	return string(v), err
}

// ForgetKeys removes every keystore entry a profile may have.
func ForgetKeys(ks keystore.Store, profile string) error {
	var errs []error
	for _, n := range []string{"admin.key", "control.key", "node.key", "ca.key", "admin-token"} {
		errs = append(errs, ks.Delete(keyName(profile, n)))
	}
	return errors.Join(errs...)
}
