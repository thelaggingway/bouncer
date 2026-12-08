// Command gwd is the credential gateway's data plane.
//
//	gwd keygen --out node.key            create the node's sealing key; prints the public key
//	gwd serve [flags]                    run the node
//
// Under systemd, secrets come from LoadCredential= files in
// $CREDENTIALS_DIRECTORY: node.key, ca.key and node-token.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/gwd"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gwd keygen --out FILE | gwd serve [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gwd:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "node.key", "private key file to create (mode 0600)")
	fs.Parse(args)
	pub, priv, err := gw.GenerateNodeKey()
	if err != nil {
		return err
	}
	if err := gw.WriteKeyFile(*out, priv[:]); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Wrote %s. Enroll it from the admin laptop with:\n  gwctl node add <id> --pubkey %s\n", *out, gw.B64.EncodeToString(pub[:]))
	fmt.Println(gw.B64.EncodeToString(pub[:]))
	return nil
}

func cred(name string) string {
	if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
		return filepath.Join(d, name)
	}
	return name
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	nodeID := fs.String("node-id", "", "this node's id in the bundle (required)")
	adminPub := fs.String("admin-pub", os.Getenv("GW_ADMIN_PUB"), "pinned admin Ed25519 public key, base64 (required)")
	nodeKey := fs.String("node-key", cred("node.key"), "node X25519 private key file")
	caCert := fs.String("ca-cert", "/etc/bouncer/ca.pem", "name-constrained CA certificate")
	caKey := fs.String("ca-key", cred("ca.key"), "CA private key")
	controlURL := fs.String("control-url", "", "control plane URL (empty: serve from cache/bundle file only)")
	nodeToken := fs.String("node-token", cred("node-token"), "file holding this node's control-plane API token")
	cache := fs.String("cache", "/var/cache/bouncer/state.enc", "encrypted cache of the last good bundle")
	bundleFile := fs.String("bundle-file", "", "optional signed bundle to start from (bootstrap or offline)")
	proxyAddr := fs.String("proxy-addr", ":8443", "explicit proxy listener (TLS when --tls-cert is set)")
	reverseAddr := fs.String("reverse-addr", "127.0.0.1:8081", "plain-HTTP reverse-mode listener, behind Caddy's :443")
	metricsAddr := fs.String("metrics-addr", "127.0.0.1:9108", "/metrics listener; keep it off public interfaces")
	tlsCert := fs.String("tls-cert", "", "public certificate for the proxy listener (Caddy-managed file; reloaded on change)")
	tlsKey := fs.String("tls-key", "", "key for --tls-cert")
	poll := fs.Duration("poll", 20*time.Second, "control plane poll/backoff ceiling")
	verbose := fs.Bool("v", false, "debug logging")
	fs.Parse(args)

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if *nodeID == "" || *adminPub == "" {
		return errors.New("--node-id and --admin-pub are required")
	}
	admin, err := gw.DecodeKey(*adminPub, 32)
	if err != nil {
		return fmt.Errorf("--admin-pub: %w", err)
	}
	pub, priv, err := gw.ReadNodeKey(*nodeKey)
	if err != nil {
		return fmt.Errorf("node key: %w", err)
	}
	authority, err := ca.Load(*caCert, *caKey)
	if err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	token := ""
	if *controlURL != "" {
		data, err := os.ReadFile(*nodeToken)
		if err != nil {
			return fmt.Errorf("node token: %w", err)
		}
		token = strings.TrimSpace(string(data))
	}
	node := gwd.New(gwd.Config{NodeID: *nodeID, NodePub: pub, NodePriv: priv, AdminKey: admin, CA: authority,
		ControlURL: strings.TrimSuffix(*controlURL, "/"), NodeToken: token, CachePath: *cache, PollInterval: *poll, Log: log})
	if err := node.LoadCache(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warn("cache not used", "err", err)
	}
	if *bundleFile != "" {
		if err := applyFile(node, *bundleFile); err != nil {
			log.Warn("bundle file not used", "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go node.Run(ctx)

	proxyLn, err := net.Listen("tcp", *proxyAddr)
	if err != nil {
		return err
	}
	if *tlsCert != "" {
		kp := &reloadingCert{cert: *tlsCert, key: *tlsKey}
		if _, err := kp.get(nil); err != nil {
			return fmt.Errorf("proxy TLS: %w", err)
		}
		// HTTP/1.1 only: CONNECT must be hijacked, which HTTP/2 cannot do.
		proxyLn = tls.NewListener(proxyLn, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: kp.get, NextProtos: []string{"http/1.1"}})
	} else {
		log.Warn("proxy listener is plain HTTP: box tokens cross the network in cleartext on CONNECT")
	}
	servers := []*http.Server{
		{Handler: node.Handler(), ReadHeaderTimeout: 15 * time.Second},
		{Addr: *reverseAddr, Handler: node.Handler(), ReadHeaderTimeout: 15 * time.Second},
		{Addr: *metricsAddr, Handler: node.Metrics, ReadHeaderTimeout: 5 * time.Second},
	}
	errc := make(chan error, 3)
	go func() { errc <- servers[0].Serve(proxyLn) }()
	go func() { errc <- servers[1].ListenAndServe() }()
	go func() { errc <- servers[2].ListenAndServe() }()
	log.Info("gwd serving", "node", *nodeID, "proxy", *proxyAddr, "reverse", *reverseAddr, "metrics", *metricsAddr)

	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(shut)
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func applyFile(n *gwd.Node, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s, err := gwd.ParseSigned(data)
	if err != nil {
		return err
	}
	return n.ApplyBundle(s)
}

// reloadingCert serves the certificate Caddy keeps renewed, re-reading it at
// most once a minute when the file changes.
type reloadingCert struct {
	cert, key string
	mu        sync.Mutex
	cur       *tls.Certificate
	mtime     time.Time
	checked   time.Time
}

func (r *reloadingCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil && time.Since(r.checked) < time.Minute {
		return r.cur, nil
	}
	r.checked = time.Now()
	st, err := os.Stat(r.cert)
	if err != nil {
		if r.cur != nil {
			return r.cur, nil
		}
		return nil, err
	}
	if r.cur != nil && st.ModTime().Equal(r.mtime) {
		return r.cur, nil
	}
	kp, err := tls.LoadX509KeyPair(r.cert, r.key)
	if err != nil {
		if r.cur != nil {
			return r.cur, nil
		}
		return nil, err
	}
	r.cur, r.mtime = &kp, st.ModTime()
	return r.cur, nil
}
