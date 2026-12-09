// Package gwd is the data plane: an explicit HTTPS proxy with selective MITM,
// a reverse proxy for base-URL clients, and the machinery that keeps both on
// the latest admin-signed bundle and control-plane revocations.
package gwd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/engine"
	"github.com/thelaggingway/bouncer/internal/gw"
)

// Config configures a node.
type Config struct {
	NodeID   string
	NodePub  *[32]byte
	NodePriv *[32]byte
	AdminKey ed25519.PublicKey // pinned; bundles signed by anything else are refused
	CA       *ca.Authority

	ControlURL   string // empty: run from the cache or a bundle file only
	NodeToken    string // bearer for the control plane's node API
	CachePath    string // encrypted copy of the last good bundle and revocations
	PollInterval time.Duration

	// AllowPrivate lets tunnels and upstreams reach loopback and private
	// addresses. Only tests set it: otherwise a box could CONNECT to the
	// node's own metrics or a private network.
	AllowPrivate bool
	// LocalBoxes means boxes run on this machine (Bouncer Desktop's Local
	// mode), so /init advertises a loopback proxy URL instead of omitting it.
	LocalBoxes bool
	// UpstreamTLS and Dial override upstream TLS roots and dialing (tests).
	UpstreamTLS *tls.Config
	Dial        func(ctx context.Context, network, addr string) (net.Conn, error)

	Log *slog.Logger
}

// Node is one running data-plane node.
type Node struct {
	cfg       Config
	state     atomic.Pointer[engine.State]
	signedB   atomic.Pointer[gw.Signed]
	signedR   atomic.Pointer[gw.Signed]
	updMu     sync.Mutex
	transport *http.Transport
	client    *http.Client // to the control plane
	Metrics   *Metrics
	audit     *auditor

	connMu sync.Mutex
	conns  map[*tracked]struct{}
}

type tracked struct {
	conn  net.Conn
	token string
}

// New creates a node. It serves nothing until a bundle is applied, from the
// cache (LoadCache), the control plane (Run) or a file (ApplyBundle).
func New(cfg Config) *Node {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 20 * time.Second
	}
	n := &Node{cfg: cfg, Metrics: NewMetrics(), conns: map[*tracked]struct{}{}}
	n.transport = &http.Transport{
		Proxy:                 nil, // never chain through the node's own proxy env
		DialContext:           n.dial,
		TLSClientConfig:       cfg.UpstreamTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute, // LLM-style APIs think before the first byte
	}
	n.client = &http.Client{Timeout: 60 * time.Second}
	n.audit = newAuditor(n)
	return n
}

// State returns the current snapshot, or nil before the first bundle.
func (n *Node) State() *engine.State { return n.state.Load() }

// dial connects upstream, refusing private destinations. The check runs on
// the address actually dialed, so DNS rebinding cannot get around it.
func (n *Node) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.cfg.Dial != nil {
		return n.cfg.Dial(ctx, network, addr)
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !n.cfg.AllowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); ip == nil || !publicIP(ip) {
				return fmt.Errorf("refusing to connect to non-public address %s", host)
			}
			return nil
		}
	}
	return d.DialContext(ctx, network, addr)
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)} // Tailscale addresses

func publicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || cgnat.Contains(ip))
}

// Close cuts every open box connection and idle upstream connection. Call it
// after the listeners have stopped and Run's context has ended; hijacked
// tunnels outlive http.Server.Shutdown otherwise.
func (n *Node) Close() {
	n.connMu.Lock()
	for t := range n.conns {
		t.conn.Close()
	}
	n.connMu.Unlock()
	n.transport.CloseIdleConnections()
	n.client.CloseIdleConnections()
}

// ApplyBundle verifies and installs a signed bundle. Older versions are
// refused, so a stale cache or a malicious control plane cannot roll back a
// rotation or a removed grant.
func (n *Node) ApplyBundle(s *gw.Signed) error {
	b, err := gw.OpenBundle(s, n.cfg.AdminKey)
	if err != nil {
		return err
	}
	if b.Node(n.cfg.NodeID) == nil {
		return fmt.Errorf("bundle v%d does not enroll node %q", b.Version, n.cfg.NodeID)
	}
	n.updMu.Lock()
	defer n.updMu.Unlock()
	cur := n.state.Load()
	var rev *gw.Revocations
	if cur != nil {
		if b.Version < cur.Bundle.Version {
			return fmt.Errorf("bundle v%d is older than v%d", b.Version, cur.Bundle.Version)
		}
		if b.Version == cur.Bundle.Version {
			return nil
		}
		rev = cur.Rev
	}
	st := engine.NewState(b, rev, n.cfg.NodeID, n.cfg.NodePub, n.cfg.NodePriv)
	if len(st.Unsealed) > 0 {
		n.cfg.Log.Warn("secrets not sealed to this node; re-run gwctl secret set", "secrets", st.Unsealed)
	}
	if n.cfg.CA != nil && len(st.MITMHosts) > 0 {
		if updated, err := n.cfg.CA.EnsureHosts(st.MITMHosts); err != nil {
			n.cfg.Log.Warn("CA host update failed", "err", err)
		} else if updated {
			n.cfg.Log.Info("CA name constraints updated for bundle hosts", "version", b.Version, "hosts", len(st.MITMHosts))
		}
	}
	n.state.Store(st)
	n.signedB.Store(s)
	n.afterUpdate(st)
	n.cfg.Log.Info("bundle applied", "version", b.Version, "secrets", len(st.Secrets))
	return nil
}

// ApplyRevocations verifies and installs a revocation snapshot.
func (n *Node) ApplyRevocations(s *gw.Signed) error {
	n.updMu.Lock()
	defer n.updMu.Unlock()
	cur := n.state.Load()
	if cur == nil {
		return errors.New("no bundle yet")
	}
	r, err := gw.OpenRevocations(s, cur.Bundle)
	if err != nil {
		return err
	}
	if r.Seq <= cur.Rev.Seq {
		return nil
	}
	st := cur.WithRevocations(r)
	n.state.Store(st)
	n.signedR.Store(s)
	n.afterUpdate(st)
	return nil
}

func (n *Node) afterUpdate(st *engine.State) {
	n.Metrics.Set("gw_bundle_version", float64(st.Bundle.Version))
	n.Metrics.Set("gw_revocation_seq", float64(st.Rev.Seq))
	n.Metrics.Set("gw_secrets_loaded", float64(len(st.Secrets)))
	n.Metrics.Set("gw_secrets_unsealable", float64(len(st.Unsealed)))
	n.Metrics.Set("gw_last_update_timestamp_seconds", float64(time.Now().Unix()))
	n.sweep(st)
	if err := n.saveCache(); err != nil {
		n.cfg.Log.Warn("cache write failed", "err", err)
	}
}

// track registers a long-lived box connection so revocation can cut it.
func (n *Node) track(c net.Conn, token string) func() {
	t := &tracked{conn: c, token: token}
	n.connMu.Lock()
	n.conns[t] = struct{}{}
	n.Metrics.Set("gw_open_connections", float64(len(n.conns)))
	n.connMu.Unlock()
	return func() {
		n.connMu.Lock()
		delete(n.conns, t)
		n.Metrics.Set("gw_open_connections", float64(len(n.conns)))
		n.connMu.Unlock()
	}
}

// sweep closes every open connection whose token no longer authenticates:
// revoked, expired, or its project or box switched off.
func (n *Node) sweep(st *engine.State) {
	now := time.Now()
	n.connMu.Lock()
	defer n.connMu.Unlock()
	for t := range n.conns {
		if _, err := st.Authenticate(t.token, now); err != nil {
			t.conn.Close()
		}
	}
}

func (n *Node) emit(e gw.Event) {
	e.TS = time.Now().UTC()
	e.Node = n.cfg.NodeID
	n.Metrics.Inc("gw_requests_total", "mode", e.Mode, "kind", e.Kind)
	if e.Mode != "tunnel" && e.LatencyMS > 0 {
		n.Metrics.Observe("gw_request_duration_seconds", e.LatencyMS/1000, "mode", e.Mode)
	}
	if e.Alarm() {
		n.Metrics.Inc("gw_alarms_total", "kind", e.Kind)
		n.cfg.Log.Warn("alarm", "kind", e.Kind, "project", e.Project, "box", e.Box, "host", e.Host,
			"stray", e.Stray, "note", e.Note)
	}
	n.audit.add(e)
}

// --- encrypted disk cache ----------------------------------------------------------------

type cacheFile struct {
	Bundle *gw.Signed `json:"bundle"`
	Rev    *gw.Signed `json:"rev,omitempty"`
}

func (n *Node) cacheKey() *[32]byte {
	k := sha256.Sum256(append([]byte("bouncer-cache-v1\n"), n.cfg.NodePriv[:]...))
	return &k
}

// saveCache writes the signed documents encrypted under a key derived from
// the node key. Secret values are already sealed; this hides the metadata
// (hosts, projects, revocations) from anyone who can read the disk.
func (n *Node) saveCache() error {
	if n.cfg.CachePath == "" || n.signedB.Load() == nil {
		return nil
	}
	plain, err := json.Marshal(cacheFile{Bundle: n.signedB.Load(), Rev: n.signedR.Load()})
	if err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	out := secretbox.Seal(nonce[:], plain, &nonce, n.cacheKey())
	tmp := n.cfg.CachePath + ".tmp"
	if err := os.MkdirAll(filepath.Dir(n.cfg.CachePath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, n.cfg.CachePath)
}

// LoadCache restores the last good state so the node serves while the
// control plane is down. Everything is verified again as if fresh.
func (n *Node) LoadCache() error {
	data, err := os.ReadFile(n.cfg.CachePath)
	if err != nil {
		return err
	}
	if len(data) < 24 {
		return errors.New("cache: truncated")
	}
	var nonce [24]byte
	copy(nonce[:], data)
	plain, ok := secretbox.Open(nil, data[24:], &nonce, n.cacheKey())
	if !ok {
		return errors.New("cache: cannot decrypt (written by another node key?)")
	}
	var c cacheFile
	if err := json.Unmarshal(plain, &c); err != nil {
		return err
	}
	if err := n.ApplyBundle(c.Bundle); err != nil {
		return err
	}
	if c.Rev != nil {
		return n.ApplyRevocations(c.Rev)
	}
	return nil
}

// ParseSigned decodes a signed document from JSON (bundle files on disk).
func ParseSigned(data []byte) (*gw.Signed, error) {
	var s gw.Signed
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
