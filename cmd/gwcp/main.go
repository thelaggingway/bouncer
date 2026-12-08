// Command gwcp is the credential gateway's control plane.
//
//	gwcp keygen --out control.key        create the token-minting key; prints the public key
//	gwcp serve [flags]                   run the API and dashboard on loopback
//
// Publish it on a private network with `tailscale serve`, which adds the
// Tailscale-User-Login header the dashboard authenticates with.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"crypto/ed25519"
	"crypto/rand"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/gw"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gwcp keygen --out FILE | gwcp serve [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := fs.String("out", "control.key", "private key file to create (mode 0600)")
		fs.Parse(os.Args[2:])
		var pub ed25519.PublicKey
		var priv ed25519.PrivateKey
		if pub, priv, err = ed25519.GenerateKey(rand.Reader); err == nil {
			if err = gw.WriteKeyFile(*out, priv.Seed()); err == nil {
				fmt.Fprintf(os.Stderr, "Wrote %s. Allow it from the admin laptop with:\n  gwctl control add %s --projects '*' --max-ttl 8760h\n",
					*out, gw.B64.EncodeToString(pub))
				fmt.Println(gw.B64.EncodeToString(pub))
			}
		}
	case "serve":
		err = serve(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gwcp:", err)
		os.Exit(1)
	}
}

func cred(name string) string {
	if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
		return filepath.Join(d, name)
	}
	return name
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := fs.String("data", "/var/lib/bouncer-cp", "state directory")
	adminPub := fs.String("admin-pub", os.Getenv("GW_ADMIN_PUB"), "pinned admin Ed25519 public key, base64 (required)")
	controlKey := fs.String("control-key", cred("control.key"), "control (minting) key file")
	listen := fs.String("listen", "127.0.0.1:8090", "listen address; keep it on loopback behind tailscale serve")
	logins := fs.String("logins", os.Getenv("GW_LOGINS"), "comma-separated Tailscale logins allowed on the dashboard and admin API")
	adminTokenFile := fs.String("admin-token", cred("admin-token"), "optional file with a bearer token for automation")
	kuma := fs.String("kuma-push-url", os.Getenv("GW_KUMA_PUSH_URL"), "optional Uptime Kuma push URL")
	adminKey := fs.String("admin-key", "", "OPT-IN web admin: admin signing key file (e.g. $CREDENTIALS_DIRECTORY/admin.key). "+
		"Lets the dashboard edit secrets, folders and tokens, but makes this host hold the root of trust. Off by default.")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *adminPub == "" {
		return errors.New("--admin-pub is required")
	}
	admin, err := gw.DecodeKey(*adminPub, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("--admin-pub: %w", err)
	}
	control, err := gw.ReadSigningKey(*controlKey)
	if err != nil {
		return fmt.Errorf("control key: %w", err)
	}
	var signing ed25519.PrivateKey
	if *adminKey != "" {
		if signing, err = gw.ReadSigningKey(*adminKey); err != nil {
			return fmt.Errorf("--admin-key: %w", err)
		}
		log.Warn("web admin enabled: this host holds the admin signing key (see README, Web admin mode)")
	}
	adminToken := ""
	if b, err := os.ReadFile(*adminTokenFile); err == nil {
		adminToken = strings.TrimSpace(string(b))
	}
	var allowed []string
	for _, l := range strings.Split(*logins, ",") {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
			allowed = append(allowed, l)
		}
	}
	srv, err := cp.Open(cp.Config{DataDir: *data, AdminKey: admin, ControlKey: control, AllowedLogins: allowed,
		AdminToken: adminToken, KumaPushURL: *kuma, AdminSigningKey: signing, Log: log})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.RunKuma(ctx)
	hs := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(shut)
	}()
	log.Info("gwcp serving", "listen", *listen, "logins", allowed)
	if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
