package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/gwd"
	"github.com/thelaggingway/bouncer/internal/keystore"
)

// LocalNodeID is the embedded node's id in a Local profile's bundle.
const LocalNodeID = "local"

// LocalOptions tune the embedded gateway. Zero values are the defaults.
type LocalOptions struct {
	UIAddr      string // web UI (default 127.0.0.1:0)
	ProxyAddr   string // selective MITM proxy (default 127.0.0.1:8443)
	ReverseAddr string // reverse mode and /init bootstrap (default 127.0.0.1:8081)

	// Tests only: let the node reach loopback upstreams and fake hosts.
	AllowPrivate bool
	UpstreamTLS  *tls.Config
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Local runs the control plane and a data-plane node inside the app. The
// root keys live in the keystore; non-secret state (the signed bundle,
// token records, the CA certificate) lives in the profile's directory.
type Local struct {
	base
	srv       *cp.Server
	node      *gwd.Node
	cpHTTP    *http.Server
	proxyHTTP *http.Server
	revHTTP   *http.Server
	proxyURL  string
	revURL    string
	cancel    context.CancelFunc
	runDone   chan struct{}
	serveDone chan struct{}
	// nodeServing gets one value per node listener as it stops.
	nodeServing chan struct{}
}

// StartLocal starts a Local profile, creating its keys and bundle on first run.
func StartLocal(p Profile, o Options) (_ *Local, err error) {
	dir, err := o.Profiles.Dir(p.ID)
	if err != nil {
		return nil, err
	}
	admin, err := signingKey(o.Keys, p.ID, "admin.key", true)
	if err != nil {
		return nil, err
	}
	control, err := signingKey(o.Keys, p.ID, "control.key", true)
	if err != nil {
		return nil, err
	}
	nodePub, nodePriv, err := localNodeKey(o.Keys, p.ID)
	if err != nil {
		return nil, err
	}
	authority, err := localCA(o.Keys, p.ID, filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}

	l := &Local{runDone: make(chan struct{}), serveDone: make(chan struct{})}
	l.profile = p
	defer func() {
		if err != nil {
			l.Close()
		}
	}()
	token := randHex(32) // this session's admin bearer; never leaves the process
	adminPub := admin.Public().(ed25519.PublicKey)
	l.srv, err = cp.Open(cp.Config{DataDir: filepath.Join(dir, "cp"), AdminKey: adminPub, ControlKey: control,
		AdminSigningKey: admin, AdminToken: token, Log: o.log().With("profile", p.ID, "part", "cp")})
	if err != nil {
		return nil, err
	}

	lo := o.Local
	cpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	proxyLn, err := net.Listen("tcp", defaultStr(lo.ProxyAddr, "127.0.0.1:8443"))
	if err != nil {
		cpLn.Close()
		return nil, fmt.Errorf("proxy listener: %w", err)
	}
	revLn, err := net.Listen("tcp", defaultStr(lo.ReverseAddr, "127.0.0.1:8081"))
	if err != nil {
		cpLn.Close()
		proxyLn.Close()
		return nil, fmt.Errorf("reverse listener: %w", err)
	}
	cpURL := "http://" + cpLn.Addr().String()
	l.proxyURL = defaultStr(p.ProxyURL, "http://"+proxyLn.Addr().String())
	l.revURL = defaultStr(p.ReverseURL, "http://"+revLn.Addr().String())

	l.cpHTTP = &http.Server{Handler: l.srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	l.proxyHTTP = &http.Server{ReadHeaderTimeout: 15 * time.Second}
	l.revHTTP = &http.Server{ReadHeaderTimeout: 15 * time.Second}
	cpDone := make(chan struct{})
	go func() { defer close(cpDone); l.cpHTTP.Serve(cpLn) }()
	go func() {
		defer close(l.serveDone)
		<-cpDone
	}()

	if err := l.ensureBundle(control.Public().(ed25519.PublicKey), nodePub); err != nil {
		proxyLn.Close()
		revLn.Close()
		return nil, err
	}
	l.api = newAdminClient(cpURL, token, nil)
	var enrolled struct {
		Token string `json:"token"`
	}
	if err := l.api.call(context.Background(), "POST", "/v1/admin/nodes", map[string]string{"id": LocalNodeID}, &enrolled); err != nil {
		proxyLn.Close()
		revLn.Close()
		return nil, fmt.Errorf("enroll local node: %w", err)
	}
	l.node = gwd.New(gwd.Config{NodeID: LocalNodeID, NodePub: nodePub, NodePriv: nodePriv, AdminKey: adminPub, CA: authority,
		ControlURL: cpURL, NodeToken: enrolled.Token, CachePath: filepath.Join(dir, "node-cache.enc"), PollInterval: 5 * time.Second,
		LocalBoxes: true, AllowPrivate: lo.AllowPrivate, UpstreamTLS: lo.UpstreamTLS, Dial: lo.Dial,
		Log: o.log().With("profile", p.ID, "part", "gwd")})
	l.proxyHTTP.Handler, l.revHTTP.Handler = l.node.Handler(), l.node.Handler()
	nodeDone := make(chan struct{}, 2)
	go func() { l.proxyHTTP.Serve(proxyLn); nodeDone <- struct{}{} }()
	go func() { l.revHTTP.Serve(revLn); nodeDone <- struct{}{} }()
	l.nodeServing = nodeDone

	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	go func() { defer close(l.runDone); l.node.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for l.node.State() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if l.node.State() == nil {
		return nil, errors.New("local node did not load the bundle")
	}

	if l.ui, err = startUI(lo.UIAddr, token, l.srv.Handler()); err != nil {
		return nil, err
	}
	l.poll = startPoller(p, l.api, o.PollInterval, o.Notify)
	return l, nil
}

var errNoChange = errors.New("no change")

// ensureBundle creates the bundle on first run and keeps the local node's
// key and addresses in it current (ports can change between runs).
func (l *Local) ensureBundle(controlPub ed25519.PublicKey, nodePub *[32]byte) error {
	err := l.srv.Edit(func(b *gw.Bundle) error {
		changed := false
		if b.Version == 0 {
			b.Nodes, b.Secrets, b.Projects = []gw.Node{}, []gw.Secret{}, []gw.Project{}
			b.ControlKeys = []gw.ControlKey{{PublicKey: controlPub, Projects: []string{"*"}, MaxTTL: int64((365 * 24 * time.Hour).Seconds())}}
			changed = true
		}
		want := gw.Node{ID: LocalNodeID, PublicKey: nodePub[:], ProxyURL: l.proxyURL, ReverseURL: l.revURL}
		if n := b.Node(LocalNodeID); n == nil {
			b.Nodes = append(b.Nodes, want)
			changed = true
		} else if string(n.PublicKey) != string(want.PublicKey) || n.ProxyURL != want.ProxyURL || n.ReverseURL != want.ReverseURL {
			*n = want
			changed = true
		}
		if !changed {
			return errNoChange
		}
		return nil
	})
	if errors.Is(err, errNoChange) {
		return nil
	}
	return err
}

// Edit changes the bundle with the local admin key (what the web admin does).
func (l *Local) Edit(f func(*gw.Bundle) error) error { return l.srv.Edit(f) }

// ProxyURL is the explicit proxy boxes on this machine use.
func (l *Local) ProxyURL() string { return l.proxyURL }

// ReverseURL serves /t/<token>/init, /env, /ca.pem and reverse mode.
func (l *Local) ReverseURL() string { return l.revURL }

// Node is the embedded data-plane node.
func (l *Local) Node() *gwd.Node { return l.node }

// Close stops the node first, so its last audit batch reaches the control
// plane, then every listener. It is safe to call on a half-started engine.
func (l *Local) Close() error {
	l.base.close()
	if l.cancel != nil {
		l.cancel()
		<-l.runDone
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range []*http.Server{l.proxyHTTP, l.revHTTP, l.cpHTTP} {
		if s != nil {
			s.Shutdown(ctx)
		}
	}
	if l.node != nil {
		l.node.Close()
	}
	if l.nodeServing != nil {
		<-l.nodeServing
		<-l.nodeServing
	}
	if l.cpHTTP != nil {
		<-l.serveDone
	}
	if l.srv != nil {
		return l.srv.Close()
	}
	return nil
}

func defaultStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func localNodeKey(ks keystore.Store, profile string) (pub, priv *[32]byte, err error) {
	k, err := ks.Get(keyName(profile, "node.key"))
	if errors.Is(err, keystore.ErrNotFound) {
		if pub, priv, err = gw.GenerateNodeKey(); err != nil {
			return nil, nil, err
		}
		return pub, priv, ks.Set(keyName(profile, "node.key"), priv[:])
	}
	if err != nil {
		return nil, nil, err
	}
	if len(k) != 32 {
		return nil, nil, errors.New("node.key: wrong size")
	}
	priv, pub = new([32]byte), new([32]byte)
	copy(priv[:], k)
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	copy(pub[:], p)
	return pub, priv, nil
}

// localCA loads the profile's CA, creating it on first run. The root starts
// out permitting only a reserved name; the node widens its name constraints
// to the bundle's secret hosts as secrets are added.
func localCA(ks keystore.Store, profile, certPath string) (*ca.Authority, error) {
	key, err := ks.Get(keyName(profile, "ca.key"))
	certPEM, ferr := os.ReadFile(certPath)
	if errors.Is(err, keystore.ErrNotFound) || errors.Is(ferr, os.ErrNotExist) {
		var keyPEM []byte
		if certPEM, keyPEM, err = ca.NewRoot("Bouncer Desktop local CA", []string{"bouncer.invalid"}); err != nil {
			return nil, err
		}
		if err := ks.Set(keyName(profile, "ca.key"), keyPEM); err != nil {
			return nil, err
		}
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return nil, err
		}
		return ca.Parse(certPEM, keyPEM)
	}
	if err != nil {
		return nil, err
	}
	if ferr != nil {
		return nil, ferr
	}
	return ca.Parse(certPEM, key)
}
