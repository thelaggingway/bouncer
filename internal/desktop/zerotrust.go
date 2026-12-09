package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/gw"
)

// ZeroTrust is a local web admin for a remote ciphertext-only control plane
// (gwcp without --admin-key). The admin key never leaves this device: the
// local cp.Server applies edits, seals secret values to every pinned node
// key, signs the bundle and pushes it with PUT /v1/admin/bundle. Minting,
// extending and revoking go to the remote, which holds the control key.
type ZeroTrust struct {
	base
	srv      *cp.Server
	adminPub ed25519.PublicKey
	profiles *Profiles
	control  ed25519.PublicKey // remote control key, if the profile names it
	log      *slog.Logger

	syncMu  sync.Mutex
	syncErr error
}

// StartZeroTrust starts a Remote Zero-Trust profile. The admin key must
// already be in the keystore (ImportAdminKey), or create it with
// GenerateAdminKey and give its public half to gwcp --admin-pub.
func StartZeroTrust(p Profile, o Options) (_ *ZeroTrust, err error) {
	admin, err := signingKey(o.Keys, p.ID, "admin.key", false)
	if err != nil {
		return nil, fmt.Errorf("zero-trust profile needs an admin key on this device: %w", err)
	}
	token, err := adminToken(o.Keys, p.ID)
	if err != nil {
		return nil, err
	}
	dir, err := o.Profiles.Dir(p.ID)
	if err != nil {
		return nil, err
	}
	z := &ZeroTrust{adminPub: admin.Public().(ed25519.PublicKey), profiles: o.Profiles,
		log: o.log().With("profile", p.ID, "part", "zerotrust")}
	z.profile = p
	if p.ControlPub != "" {
		k, err := gw.DecodeKey(p.ControlPub, ed25519.PublicKeySize)
		if err != nil {
			return nil, fmt.Errorf("control public key: %w", err)
		}
		z.control = k
	}
	defer func() {
		if err != nil {
			z.Close()
		}
	}()
	z.api = newAdminClient(p.ServerURL, token, o.HTTPClient)
	// The local server signs only bundles. Its own control key is a throwaway:
	// tokens and revocations come from the remote.
	_, throwaway, _ := ed25519.GenerateKey(rand.Reader)
	session := randHex(32)
	z.srv, err = cp.Open(cp.Config{DataDir: filepath.Join(dir, "zt"), AdminKey: z.adminPub, ControlKey: throwaway,
		AdminSigningKey: admin, AdminToken: session, Bridge: bridge{z}, Log: z.log})
	if err != nil {
		return nil, err
	}
	if err := z.Sync(context.Background()); err != nil {
		z.log.Warn("first sync failed", "err", err)
	}
	if z.ui, err = startUI("", session, z.syncing(z.srv.Handler())); err != nil {
		return nil, err
	}
	z.poll = startPoller(p, z.api, o.PollInterval, o.Notify)
	return z, nil
}

// syncing refreshes from the remote before each page or action. Writes are
// refused while the remote bundle fails verification or the pins.
func (z *ZeroTrust) syncing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/ui/") {
			err := z.Sync(r.Context())
			if err != nil && r.Method == http.MethodPost {
				http.Error(w, "refusing to change the bundle: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Sync fetches the remote bundle, verifies its signature against this
// device's admin key and its node keys against the pins, adopts it when it
// is newer, and mirrors tokens, revocations, node health and events.
func (z *ZeroTrust) Sync(ctx context.Context) error {
	z.syncMu.Lock()
	defer z.syncMu.Unlock()
	z.syncErr = z.syncLocked(ctx)
	return z.syncErr
}

func (z *ZeroTrust) syncLocked(ctx context.Context) error {
	signed, err := z.api.bundle(ctx)
	if err != nil {
		return err
	}
	if signed != nil {
		b, err := gw.OpenBundle(signed, z.adminPub)
		if err != nil {
			return fmt.Errorf("remote bundle is not signed by this device's admin key: %w", err)
		}
		pins, err := z.profiles.ReadPins(z.profile.ID)
		if err != nil {
			return err
		}
		// Trust on first use; after that, every node key must match its pin.
		if err := pins.Check(b, len(pins.Nodes) == 0); err != nil {
			return err
		}
		if v, _ := z.srv.Status(); b.Version > v {
			if err := z.srv.PutBundle(signed); err != nil {
				return err
			}
		}
		if err := z.profiles.WritePins(z.profile.ID, PinsFrom(b)); err != nil {
			return err
		}
	}
	tokens, err := z.api.tokens(ctx)
	if err != nil {
		return err
	}
	st, err := z.api.status(ctx)
	if err != nil {
		return err
	}
	events, err := z.api.events(ctx, 1000)
	if err != nil {
		return err
	}
	z.srv.Mirror(cp.MirrorState{Tokens: tokens, Rev: st.Revocations, Nodes: st.Nodes, Events: events})
	return nil
}

// Edit syncs, then applies f locally, seals, signs and publishes.
func (z *ZeroTrust) Edit(ctx context.Context, f func(*gw.Bundle) error) error {
	if err := z.Sync(ctx); err != nil {
		return err
	}
	return z.srv.Edit(f)
}

// AddNode enrolls a data-plane node: its sealing key goes into the signed
// bundle (and the pins), and the remote issues its API token, returned here.
// Existing secrets must be rotated to be sealed to the new node.
func (z *ZeroTrust) AddNode(ctx context.Context, n gw.Node) (string, error) {
	if !gw.SlugRE.MatchString(n.ID) || len(n.PublicKey) != 32 {
		return "", errors.New("node: need a slug id and a 32-byte X25519 public key")
	}
	if err := z.Edit(ctx, func(b *gw.Bundle) error {
		if b.Node(n.ID) != nil {
			return fmt.Errorf("node %s is already enrolled", n.ID)
		}
		b.Nodes = append(b.Nodes, n)
		return nil
	}); err != nil {
		return "", err
	}
	var out struct {
		Token string `json:"token"`
	}
	return out.Token, z.api.call(ctx, "POST", "/v1/admin/nodes", map[string]string{"id": n.ID}, &out)
}

// Server is the local web admin (tests read its state).
func (z *ZeroTrust) Server() *cp.Server { return z.srv }

// Close stops the UI, the poller and the local server.
func (z *ZeroTrust) Close() error {
	z.base.close()
	if z.srv != nil {
		return z.srv.Close()
	}
	return nil
}

// --- cp.Bridge ------------------------------------------------------------------

// bridge is ZeroTrust's cp.Bridge (separate so its methods do not clash with
// the Engine's).
type bridge struct{ z *ZeroTrust }

// ControlKey implements cp.Bridge.
func (br bridge) ControlKey() ed25519.PublicKey { return br.z.control }

// Publish implements cp.Bridge: it pushes a bundle the local server signed.
// Node keys already pinned must be unchanged; nodes added here are pinned.
func (br bridge) Publish(signed *gw.Signed, b *gw.Bundle) error {
	z := br.z
	pins, err := z.profiles.ReadPins(z.profile.ID)
	if err != nil {
		return err
	}
	if err := pins.Check(b, true); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := z.api.call(ctx, "PUT", "/v1/admin/bundle", signed, nil); err != nil {
		return err
	}
	z.log.Info("bundle signed here and published", "version", b.Version)
	return z.profiles.WritePins(z.profile.ID, PinsFrom(b))
}

// Mint implements cp.Bridge.
func (br bridge) Mint(req cp.MintRequest) (string, cp.TokenRecord, error) {
	z := br.z
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return z.api.mint(ctx, req)
}

// Extend implements cp.Bridge.
func (br bridge) Extend(id string, add time.Duration) (cp.TokenRecord, error) {
	z := br.z
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return z.api.extend(ctx, id, add)
}

// Revoke implements cp.Bridge.
func (br bridge) Revoke(req cp.RevokeRequest, on bool) error {
	z := br.z
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return z.api.revoke(ctx, req, on)
}

// GenerateAdminKey creates a new admin key for a Zero-Trust profile in the
// keystore and returns its public half (base64) for gwcp --admin-pub.
func GenerateAdminKey(o Options, profile string) (string, error) {
	k, err := signingKey(o.Keys, profile, "admin.key", true)
	if err != nil {
		return "", err
	}
	return gw.B64.EncodeToString(k.Public().(ed25519.PublicKey)), nil
}
