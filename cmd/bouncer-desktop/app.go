// Command bouncer-desktop is Bouncer Desktop: profiles in three modes (Local,
// Remote Client, Remote Zero-Trust), the web admin in a native window, a
// system tray with Quick Mint and a kill switch, and native alarm
// notifications.
//
// The GUI needs Wails and the OS WebView, so it builds only with tags:
//
//	go build -tags desktop,production ./cmd/bouncer-desktop            # macOS, Windows
//	go build -tags desktop,production,webkit2_41 ./cmd/bouncer-desktop # Linux (WebKitGTK 4.1)
//
// Without tags, `go build ./...` produces a headless binary that runs the
// active profile and prints its web admin URL (servers, CI, VMs).
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/desktop"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/keystore"
)

// App is what the window's onboarding and profile switcher call (Wails
// binds its exported methods) and what the tray uses.
type App struct {
	mgr *desktop.Manager
}

// openKeys picks the OS keychain, or an encrypted file when there is none
// and BOUNCER_KEYSTORE_PASSPHRASE is set (headless Linux without Secret Service).
func openKeys(dir string) (keystore.Store, string, error) {
	if os.Getenv("BOUNCER_KEYSTORE") != "file" {
		if k := keystore.OS("bouncer-desktop"); k.Available() {
			return k, "OS keychain", nil
		}
	}
	pass := os.Getenv("BOUNCER_KEYSTORE_PASSPHRASE")
	if pass == "" {
		return nil, "", errors.New("no OS keychain available: set BOUNCER_KEYSTORE_PASSPHRASE to use an encrypted key file instead")
	}
	f, err := keystore.OpenFile(filepath.Join(dir, "keys.enc"), pass)
	return f, "encrypted file", err
}

func newApp(dir string, notify func(desktop.Alarm), local desktop.LocalOptions) (*App, string, error) {
	ps, err := desktop.OpenProfiles(dir)
	if err != nil {
		return nil, "", err
	}
	local.ProxyAddr = cmp.Or(local.ProxyAddr, os.Getenv("BOUNCER_PROXY_ADDR"))
	local.ReverseAddr = cmp.Or(local.ReverseAddr, os.Getenv("BOUNCER_REVERSE_ADDR"))
	ks, kind, err := openKeys(dir)
	if err != nil {
		return nil, "", err
	}
	return &App{mgr: desktop.NewManager(desktop.Options{Profiles: ps, Keys: ks, Notify: notify, Local: local})}, kind, nil
}

// ProfileView is a profile as the switcher shows it.
type ProfileView struct {
	desktop.Profile
	Active bool `json:"active"`
}

// Profiles lists saved profiles.
func (a *App) Profiles() ([]ProfileView, error) {
	list, active, err := a.mgr.Profiles().List()
	out := make([]ProfileView, 0, len(list))
	for _, p := range list {
		out = append(out, ProfileView{Profile: p, Active: p.ID == active})
	}
	return out, err
}

// ProfileInput is the onboarding form.
type ProfileInput struct {
	Name           string `json:"name"`
	Mode           string `json:"mode"`
	ServerURL      string `json:"server_url"`
	AdminToken     string `json:"admin_token"`     // remote, zerotrust; stored in the keystore only
	ControlPub     string `json:"control_pub"`     // zerotrust
	AdminKey       string `json:"admin_key"`       // zerotrust: base64 seed to import; empty generates one
	FavoriteFolder string `json:"favorite_folder"` // Quick Mint
	FavoriteBox    string `json:"favorite_box"`
}

// Created reports a new profile; AdminPub is set when a Zero-Trust admin
// key was generated here and must be given to gwcp --admin-pub.
type Created struct {
	ID       string `json:"id"`
	AdminPub string `json:"admin_pub,omitempty"`
}

// CreateProfile saves a profile and its credentials.
func (a *App) CreateProfile(in ProfileInput) (Created, error) {
	p := desktop.Profile{ID: slug(in.Name), Name: strings.TrimSpace(in.Name), Mode: desktop.Mode(in.Mode),
		ServerURL: strings.TrimSpace(in.ServerURL), ControlPub: strings.TrimSpace(in.ControlPub),
		FavoriteFolder: strings.TrimSpace(in.FavoriteFolder), FavoriteBox: strings.TrimSpace(in.FavoriteBox)}
	if p.Name == "" {
		p.Name = string(p.Mode)
	}
	if _, err := a.mgr.Profiles().Get(p.ID); err == nil {
		return Created{}, fmt.Errorf("a profile named %q already exists", p.ID)
	}
	if err := p.Validate(); err != nil {
		return Created{}, err
	}
	ks := a.mgr.Options().Keys
	out := Created{ID: p.ID}
	if tok := strings.TrimSpace(in.AdminToken); tok != "" && p.Mode != desktop.ModeLocal {
		if err := desktop.SetAdminToken(ks, p.ID, tok); err != nil {
			return out, err
		}
	}
	if p.Mode == desktop.ModeZeroTrust {
		if seed := strings.TrimSpace(in.AdminKey); seed != "" {
			raw, err := gw.DecodeKey(seed, 32)
			if err != nil {
				return out, fmt.Errorf("admin key: %w", err)
			}
			if err := desktop.ImportAdminKey(ks, p.ID, raw); err != nil {
				return out, err
			}
		} else {
			pub, err := desktop.GenerateAdminKey(a.mgr.Options(), p.ID)
			if err != nil {
				return out, err
			}
			out.AdminPub = pub
		}
	}
	return out, a.mgr.Profiles().Save(p)
}

// DeleteProfile removes a profile, its state and its keys.
func (a *App) DeleteProfile(id string) error {
	if e := a.mgr.Active(); e != nil && e.Profile().ID == id {
		if err := a.mgr.Close(); err != nil {
			return err
		}
	}
	if err := a.mgr.Profiles().Delete(id); err != nil {
		return err
	}
	return desktop.ForgetKeys(a.mgr.Options().Keys, id)
}

// Open starts a profile (closing the running one) and returns the URL the
// window loads.
func (a *App) Open(id string) (string, error) {
	e, err := a.mgr.Switch(id)
	if err != nil {
		return "", err
	}
	return e.URL(), nil
}

// Status is the running profile's health.
func (a *App) Status() (desktop.Status, error) {
	st, ok := a.mgr.Status()
	if !ok {
		return st, desktop.ErrNoProfile
	}
	return st, nil
}

// QuickMint mints a 1h token for the favorite folder and returns the
// one-line box setup command (or the token when the bundle has no reverse URL).
func (a *App) QuickMint() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, err := a.mgr.QuickMint(ctx, time.Hour)
	if err != nil {
		return "", err
	}
	if m.InitCmd != "" {
		return m.InitCmd, nil
	}
	return m.Token, nil
}

// KillSwitch revokes every live token of the running profile.
func (a *App) KillSwitch() (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return a.mgr.KillSwitch(ctx)
}

// RevokeToken switches off one token (tray and scripts; the web admin has its own buttons).
func (a *App) RevokeToken(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return a.mgr.Revoke(ctx, cp.RevokeRequest{Kind: "token", Value: id}, true)
}

// Close stops the running profile.
func (a *App) Close() error { return a.mgr.Close() }

func slug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-._")
	if s == "" {
		s = "profile"
	}
	return s[:min(len(s), 63)]
}
