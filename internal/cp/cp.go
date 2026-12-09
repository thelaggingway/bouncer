// Package cp is the control plane (gwcp). It stores the admin-signed bundle
// (ciphertext only), mints box tokens with its narrow control key, publishes
// signed revocations, collects audit metadata, and serves the dashboard.
//
// It never sees a secret value and cannot change the bundle: nodes verify the
// bundle against the pinned offline admin key, so a compromised control plane
// can deny service and mint tokens within its key's limits, nothing more.
package cp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// Config configures the control plane.
type Config struct {
	DataDir       string
	AdminKey      ed25519.PublicKey  // bundles must be signed by this key
	ControlKey    ed25519.PrivateKey // mints tokens and signs revocations
	AllowedLogins []string           // Tailscale logins allowed on the admin API and dashboard
	AdminToken    string             // optional bearer for automation (box provisioning scripts)
	KumaPushURL   string             // optional Uptime Kuma push monitor
	// AdminSigningKey enables the web admin (see webadmin.go). Nil, the
	// default, keeps gwcp ciphertext-only: it cannot change the bundle.
	AdminSigningKey ed25519.PrivateKey
	// Bridge, with AdminSigningKey, makes this a local web admin for a remote
	// ciphertext-only control plane (see bridge.go).
	Bridge Bridge
	Log    *slog.Logger
}

// TokenRecord is what the control plane remembers about a minted token. The
// token itself is shown once and never stored.
type TokenRecord struct {
	ID       string    `json:"id"`
	Project  string    `json:"project"`
	Box      string    `json:"box"`
	IssuedAt time.Time `json:"issued_at"`
	Expires  time.Time `json:"expires"`
	MintedBy string    `json:"minted_by"`
}

type state struct {
	Bundle     *gw.Signed        `json:"bundle,omitempty"`
	Rev        gw.Revocations    `json:"revocations"`
	Tokens     []TokenRecord     `json:"tokens"`
	NodeTokens map[string]string `json:"node_tokens"` // node id → sha256(token) hex
}

type nodeSeen struct {
	At      time.Time
	Version int64
	Addr    string
}

// Server is a running control plane.
type Server struct {
	cfg Config

	mu        sync.Mutex
	st        state
	bundle    *gw.Bundle // parsed st.Bundle
	revSigned *gw.Signed
	changed   chan struct{} // closed and replaced on every change (long-poll wakeup)
	seen      map[string]nodeSeen
	events    *eventLog
	csrfKey   []byte
}

// Open loads (or initializes) the control plane's state.
func Open(cfg Config) (*Server, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if cfg.AdminSigningKey != nil && !cfg.AdminSigningKey.Public().(ed25519.PublicKey).Equal(cfg.AdminKey) {
		return nil, errors.New("--admin-key does not match --admin-pub")
	}
	s := &Server{cfg: cfg, changed: make(chan struct{}), seen: map[string]nodeSeen{}, csrfKey: newCSRFKey(),
		st: state{NodeTokens: map[string]string{}}}
	data, err := os.ReadFile(s.statePath())
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &s.st); err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	if s.st.NodeTokens == nil {
		s.st.NodeTokens = map[string]string{}
	}
	if s.st.Bundle != nil {
		if s.bundle, err = gw.OpenBundle(s.st.Bundle, cfg.AdminKey); err != nil {
			return nil, fmt.Errorf("stored bundle: %w", err)
		}
	}
	if s.events, err = openEventLog(filepath.Join(cfg.DataDir, "events")); err != nil {
		return nil, err
	}
	if err := s.signRev(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) statePath() string { return filepath.Join(s.cfg.DataDir, "state.json") }

// save persists state and wakes long-pollers. Callers hold s.mu.
func (s *Server) save() error {
	data, err := json.MarshalIndent(s.st, "", " ")
	if err != nil {
		return err
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.statePath()); err != nil {
		return err
	}
	close(s.changed)
	s.changed = make(chan struct{})
	return nil
}

// signRev re-signs the revocation snapshot after dropping expired tokens.
// Callers hold s.mu (or own s exclusively).
func (s *Server) signRev() error {
	now := time.Now().Unix()
	for id, exp := range s.st.Rev.Tokens {
		if exp < now {
			delete(s.st.Rev.Tokens, id)
		}
	}
	for id, exp := range s.st.Rev.Extensions {
		if exp < now {
			delete(s.st.Rev.Extensions, id)
		}
	}
	s.st.Rev.IssuedAt = time.Now().UTC()
	signed, err := gw.SignRevocations(s.cfg.ControlKey, &s.st.Rev)
	if err != nil {
		return err
	}
	s.revSigned = signed
	return nil
}

// Handler returns the HTTP API and dashboard.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/node/bundle", s.node(s.getNodeBundle))
	mux.HandleFunc("GET /v1/node/revocations", s.node(s.getNodeRevocations))
	mux.HandleFunc("POST /v1/node/events", s.node(s.postNodeEvents))

	mux.HandleFunc("GET /v1/admin/bundle", s.admin(s.getBundle))
	mux.HandleFunc("PUT /v1/admin/bundle", s.admin(s.putBundle))
	mux.HandleFunc("POST /v1/admin/nodes", s.admin(s.postNode))
	mux.HandleFunc("GET /v1/admin/tokens", s.admin(s.getTokens))
	mux.HandleFunc("POST /v1/admin/tokens", s.admin(s.postToken))
	mux.HandleFunc("POST /v1/admin/tokens/extend", s.admin(s.postExtendToken))
	mux.HandleFunc("POST /v1/admin/revoke", s.admin(s.postRevoke(true)))
	mux.HandleFunc("POST /v1/admin/restore", s.admin(s.postRevoke(false)))
	mux.HandleFunc("GET /v1/admin/status", s.admin(s.getStatus))
	mux.HandleFunc("GET /v1/admin/events", s.admin(s.getEvents))

	mux.HandleFunc("GET /{$}", s.admin(s.dashboard))
	mux.HandleFunc("GET /tokens", s.admin(s.tokensPage))
	mux.HandleFunc("GET /events", s.admin(s.eventsPage))
	mux.HandleFunc("GET /nodes", s.admin(s.nodesPage))
	mux.HandleFunc("GET /ui/app.css", uiAsset("app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /ui/app.js", uiAsset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("POST /ui/{action}", s.admin(s.uiAction))
	s.adminRoutes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

// --- auth --------------------------------------------------------------------------------

type ctxKey struct{}

func who(r *http.Request) string { v, _ := r.Context().Value(ctxKey{}).(string); return v }

func bearer(r *http.Request) string {
	v := r.Header.Get("Authorization")
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func (s *Server) node(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sum := hashToken(bearer(r))
		s.mu.Lock()
		id := ""
		for nid, hsh := range s.st.NodeTokens {
			if subtle.ConstantTimeCompare([]byte(hsh), []byte(sum)) == 1 {
				id = nid
			}
		}
		s.mu.Unlock()
		if id == "" || bearer(r) == "" {
			http.Error(w, "unknown node", http.StatusUnauthorized)
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	}
}

// admin admits the automation bearer token, or a Tailscale login on the
// allow list. The login header is trusted only from loopback, where
// `tailscale serve` connects from; anyone else could forge it.
func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := ""
		viaBearer := false
		if t := bearer(r); t != "" && s.cfg.AdminToken != "" &&
			subtle.ConstantTimeCompare([]byte(t), []byte(s.cfg.AdminToken)) == 1 {
			id = "admin-token"
			viaBearer = true
		} else if login := strings.ToLower(strings.TrimSpace(r.Header.Get("Tailscale-User-Login"))); login != "" &&
			loopback(r.RemoteAddr) && slices.Contains(s.cfg.AllowedLogins, login) {
			id = login
		}
		if id == "" {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		// Tailscale login is ambient in a browser. Require a content type
		// that cross-origin HTML forms cannot send to the JSON write API.
		if !viaBearer && (r.Method == http.MethodPost || r.Method == http.MethodPut) && strings.HasPrefix(r.URL.Path, "/v1/admin/") {
			if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
				http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, id)
		h(w, r.WithContext(context.WithValue(ctx, adminBearerKey{}, viaBearer)))
	}
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// --- node API ----------------------------------------------------------------------------

func intParam(r *http.Request, k string) int64 {
	v, _ := strconv.ParseInt(r.URL.Query().Get(k), 10, 64)
	return v
}

func waitFor(r *http.Request) time.Duration {
	return time.Duration(min(max(intParam(r, "wait"), 0), 55)) * time.Second
}

// longPoll calls ready until it returns a document or the wait runs out.
func (s *Server) longPoll(w http.ResponseWriter, r *http.Request, ready func() *gw.Signed) {
	deadline := time.NewTimer(waitFor(r))
	defer deadline.Stop()
	for {
		s.mu.Lock()
		doc, ch := ready(), s.changed
		s.mu.Unlock()
		if doc != nil {
			writeJSON(w, doc)
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) getNodeBundle(w http.ResponseWriter, r *http.Request) {
	have := intParam(r, "have")
	s.mu.Lock()
	s.seen[who(r)] = nodeSeen{At: time.Now(), Version: have, Addr: r.RemoteAddr}
	s.mu.Unlock()
	s.longPoll(w, r, func() *gw.Signed {
		if s.bundle != nil && s.bundle.Version > have {
			return s.st.Bundle
		}
		return nil
	})
}

func (s *Server) getNodeRevocations(w http.ResponseWriter, r *http.Request) {
	after := intParam(r, "after")
	s.longPoll(w, r, func() *gw.Signed {
		if s.st.Rev.Seq > after {
			return s.revSigned
		}
		return nil
	})
}

func (s *Server) postNodeEvents(w http.ResponseWriter, r *http.Request) {
	var batch []gw.Event
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&batch); err != nil {
		http.Error(w, "bad events", http.StatusBadRequest)
		return
	}
	for i := range batch {
		batch[i].Node = who(r) // a node may only speak for itself
		cleanAuditEvent(&batch[i])
	}
	if err := s.events.add(batch); err != nil {
		s.cfg.Log.Warn("event log write failed", "err", err)
	}
	for _, e := range batch {
		if e.Alarm() {
			s.cfg.Log.Warn("alarm", "node", e.Node, "kind", e.Kind, "project", e.Project, "box", e.Box,
				"host", e.Host, "stray", e.Stray, "secrets", e.Secrets)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- admin API ---------------------------------------------------------------------------

func (s *Server) getBundle(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	b := s.st.Bundle
	s.mu.Unlock()
	if b == nil {
		http.Error(w, "no bundle yet", http.StatusNotFound)
		return
	}
	writeJSON(w, b)
}

// PutBundle stores a new admin-signed bundle.
func (s *Server) PutBundle(signed *gw.Signed) error {
	b, err := gw.OpenBundle(signed, s.cfg.AdminKey)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle != nil && b.Version <= s.bundle.Version {
		return fmt.Errorf("bundle v%d is not newer than v%d", b.Version, s.bundle.Version)
	}
	pub := s.controlPub()
	if !slices.ContainsFunc(b.ControlKeys, func(k gw.ControlKey) bool { return pub.Equal(k.PublicKey) }) {
		s.cfg.Log.Warn("bundle does not list this control plane's key; tokens it mints will be refused")
	}
	return s.setBundle(signed, b)
}

// setBundle persists a new bundle and only then serves it: if the write
// fails, nodes keep getting the previous bundle. Callers hold s.mu.
func (s *Server) setBundle(signed *gw.Signed, b *gw.Bundle) error {
	oldSigned, old := s.st.Bundle, s.bundle
	s.st.Bundle, s.bundle = signed, b
	if err := s.save(); err != nil {
		s.st.Bundle, s.bundle = oldSigned, old
		return err
	}
	return nil
}

func (s *Server) putBundle(w http.ResponseWriter, r *http.Request) {
	var signed gw.Signed
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&signed); err != nil {
		http.Error(w, "bad bundle", http.StatusBadRequest)
		return
	}
	if err := s.PutBundle(&signed); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.cfg.Log.Info("bundle stored", "by", who(r))
	w.WriteHeader(http.StatusNoContent)
}

// postNode issues (or replaces) a node's API token. The node's sealing key
// is pinned separately, in the admin-signed bundle.
func (s *Server) postNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || !gw.SlugRE.MatchString(req.ID) {
		http.Error(w, "need {\"id\": \"<node>\"}", http.StatusBadRequest)
		return
	}
	tok := randToken("gwn1_")
	s.mu.Lock()
	s.st.NodeTokens[req.ID] = hashToken(tok)
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"id": req.ID, "token": tok})
}

func randToken(prefix string) string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func (s *Server) getTokens(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, s.st.Tokens)
}

// MintRequest asks for a box token.
type MintRequest struct {
	Project    string `json:"project"`
	Box        string `json:"box"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

// Mint signs a token for a project's box, within the control key's limits.
func (s *Server) Mint(req MintRequest, by string) (string, TokenRecord, error) {
	if s.cfg.Bridge != nil {
		return s.cfg.Bridge.Mint(req)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mintLocked(req, by)
}

func (s *Server) mintLocked(req MintRequest, by string) (string, TokenRecord, error) {
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 86400
	}
	switch {
	case s.bundle == nil:
		return "", TokenRecord{}, errors.New("no bundle yet")
	case s.bundle.Project(req.Project) == nil:
		return "", TokenRecord{}, fmt.Errorf("unknown project %q", req.Project)
	case !gw.SlugRE.MatchString(req.Box):
		return "", TokenRecord{}, errors.New("box: lowercase letters, digits, . _ -")
	case req.TTLSeconds < 60:
		return "", TokenRecord{}, errors.New("ttl must be at least a minute")
	}
	pub := s.controlPub()
	i := slices.IndexFunc(s.bundle.ControlKeys, func(k gw.ControlKey) bool { return pub.Equal(k.PublicKey) })
	if i < 0 {
		return "", TokenRecord{}, errors.New("the bundle does not list this control key (gwctl control add)")
	}
	if k := s.bundle.ControlKeys[i]; !k.Allows(req.Project) || req.TTLSeconds > k.MaxTTL {
		return "", TokenRecord{}, fmt.Errorf("control key may not mint for %q with ttl %ds (max %ds)",
			req.Project, req.TTLSeconds, k.MaxTTL)
	}
	now := time.Now()
	c := gw.Claims{ID: gw.NewTokenID(), Project: req.Project, Box: req.Box,
		IssuedAt: now.Unix(), Expires: now.Unix() + req.TTLSeconds}
	tok, err := gw.MintToken(s.cfg.ControlKey, c)
	if err != nil {
		return "", TokenRecord{}, err
	}
	rec := TokenRecord{ID: c.ID, Project: c.Project, Box: c.Box, IssuedAt: now.UTC(),
		Expires: time.Unix(c.Expires, 0).UTC(), MintedBy: by}
	// Forget records that expired a week ago; the dashboard shows the rest.
	s.st.Tokens = slices.DeleteFunc(s.st.Tokens, func(t TokenRecord) bool { return time.Since(t.Expires) > 7*24*time.Hour })
	s.st.Tokens = append(s.st.Tokens, rec)
	return tok, rec, s.save()
}

func (s *Server) postToken(w http.ResponseWriter, r *http.Request) {
	var req MintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	tok, rec, err := s.Mint(req, who(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.cfg.Log.Info("token minted", "id", rec.ID, "project", rec.Project, "box", rec.Box, "by", who(r))
	writeJSON(w, map[string]any{"token": tok, "record": rec})
}

// ExtendTokenRequest asks to extend a minted token's expiry without changing
// the token string on the box.
type ExtendTokenRequest struct {
	ID         string `json:"id"`
	AddSeconds int64  `json:"add_seconds"`
}

// ExtendToken extends a token's expiry by add (measured from max(expires, now))
// within the control key's MaxTTL, and pushes the extension to every node via
// the signed revocation snapshot.
func (s *Server) ExtendToken(id string, add time.Duration) (TokenRecord, error) {
	if add < time.Minute {
		return TokenRecord{}, errors.New("extension must be at least 1m")
	}
	if s.cfg.Bridge != nil {
		return s.cfg.Bridge.Extend(id, add)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil {
		return TokenRecord{}, errors.New("no bundle yet")
	}
	idx := slices.IndexFunc(s.st.Tokens, func(t TokenRecord) bool { return t.ID == id })
	if idx < 0 {
		return TokenRecord{}, fmt.Errorf("unknown token %q", id)
	}
	if s.st.Rev.Tokens[id] != 0 {
		return TokenRecord{}, errors.New("cannot extend a revoked token; restore it first")
	}
	rec := s.st.Tokens[idx]
	pub := s.controlPub()
	ki := slices.IndexFunc(s.bundle.ControlKeys, func(k gw.ControlKey) bool { return pub.Equal(k.PublicKey) })
	if ki < 0 {
		return TokenRecord{}, errors.New("the bundle does not list this control key")
	}
	k := s.bundle.ControlKeys[ki]
	if !k.Allows(rec.Project) {
		return TokenRecord{}, fmt.Errorf("control key may not extend tokens for %q", rec.Project)
	}
	now := time.Now().UTC()
	base := rec.Expires
	if now.After(base) {
		base = now
	}
	newExp := base.Add(add)
	maxExp := now.Add(time.Duration(k.MaxTTL) * time.Second)
	if newExp.After(maxExp) {
		return TokenRecord{}, fmt.Errorf("extended expiry exceeds control key max TTL (%s)", time.Duration(k.MaxTTL)*time.Second)
	}
	rec.Expires = newExp
	s.st.Tokens[idx] = rec
	if s.st.Rev.Extensions == nil {
		s.st.Rev.Extensions = map[string]int64{}
	}
	s.st.Rev.Extensions[id] = newExp.Unix()
	s.st.Rev.Seq++
	if err := s.signRev(); err != nil {
		return TokenRecord{}, err
	}
	return rec, s.save()
}

func (s *Server) postExtendToken(w http.ResponseWriter, r *http.Request) {
	var req ExtendTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rec, err := s.ExtendToken(req.ID, time.Duration(req.AddSeconds)*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.cfg.Log.Info("token extended", "id", rec.ID, "project", rec.Project, "box", rec.Box, "expires", rec.Expires, "by", who(r))
	writeJSON(w, map[string]any{"record": rec})
}

// RevokeRequest switches something off (or back on with restore).
type RevokeRequest struct {
	Kind  string `json:"kind"` // token | box (project/box) | project | secret
	Value string `json:"value"`
}

// Revoke applies a revocation (on=true) or restores access (on=false) and
// wakes every node's long-poll.
func (s *Server) Revoke(req RevokeRequest, on bool) error {
	if s.cfg.Bridge != nil {
		return s.cfg.Bridge.Revoke(req, on)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rv := &s.st.Rev
	toggle := func(list *[]string) {
		*list = slices.DeleteFunc(*list, func(x string) bool { return x == req.Value })
		if on {
			*list = append(*list, req.Value)
			slices.Sort(*list)
		}
	}
	switch req.Kind {
	case "token":
		if rv.Tokens == nil {
			rv.Tokens = map[string]int64{}
		}
		if !on {
			delete(rv.Tokens, req.Value)
			break
		}
		// Keep the entry until the token would have expired anyway.
		exp := time.Now().Add(366 * 24 * time.Hour).Unix()
		if i := slices.IndexFunc(s.st.Tokens, func(t TokenRecord) bool { return t.ID == req.Value }); i >= 0 {
			exp = s.st.Tokens[i].Expires.Unix()
		}
		if extExp := rv.Extensions[req.Value]; extExp > exp {
			exp = extExp
		}
		delete(rv.Extensions, req.Value)
		rv.Tokens[req.Value] = exp
	case "box":
		if p, b, ok := strings.Cut(req.Value, "/"); !ok || !gw.SlugRE.MatchString(p) || !gw.SlugRE.MatchString(b) {
			return errors.New("box: use project/box")
		}
		toggle(&rv.Boxes)
	case "project":
		toggle(&rv.Projects)
	case "secret":
		toggle(&rv.Secrets)
	default:
		return fmt.Errorf("unknown kind %q", req.Kind)
	}
	rv.Seq++
	if err := s.signRev(); err != nil {
		return err
	}
	return s.save()
}

// parseDuration parses Go durations ("30m", "24h", "8760h") plus day ("7d",
// "30d") and year ("1y") shorthand for human-friendly TTL inputs.
func parseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if v, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	if v, ok := strings.CutSuffix(s, "y"); ok {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(n * float64(365*24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func (s *Server) postRevoke(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req RevokeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := s.Revoke(req, on); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.cfg.Log.Info("revocation changed", "kind", req.Kind, "value", req.Value, "revoked", on, "by", who(r))
		w.WriteHeader(http.StatusNoContent)
	}
}

// NodeStatus is one node's health as the control plane sees it.
type NodeStatus struct {
	ID       string    `json:"id"`
	LastSeen time.Time `json:"last_seen"`
	Version  int64     `json:"version"`
	Healthy  bool      `json:"healthy"`
}

// Status reports the bundle version and every enrolled node's health.
func (s *Server) Status() (version int64, nodes []NodeStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Server) statusLocked() (version int64, nodes []NodeStatus) {
	if s.bundle == nil {
		return 0, nil
	}
	for _, n := range s.bundle.Nodes {
		seen := s.seen[n.ID]
		nodes = append(nodes, NodeStatus{ID: n.ID, LastSeen: seen.At, Version: seen.Version,
			Healthy: time.Since(seen.At) < 90*time.Second})
	}
	return s.bundle.Version, nodes
}

func (s *Server) getStatus(w http.ResponseWriter, _ *http.Request) {
	v, nodes := s.Status()
	s.mu.Lock()
	rev := s.st.Rev // Revoke and ExtendToken edit these maps and slices in place
	rev.Tokens, rev.Extensions = maps.Clone(rev.Tokens), maps.Clone(rev.Extensions)
	rev.Projects, rev.Boxes, rev.Secrets = slices.Clone(rev.Projects), slices.Clone(rev.Boxes), slices.Clone(rev.Secrets)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"bundle_version": v, "nodes": nodes, "revocations": rev})
}

func (s *Server) getEvents(w http.ResponseWriter, r *http.Request) {
	n := int(intParam(r, "limit"))
	if n <= 0 || n > 5000 {
		n = 200
	}
	writeJSON(w, s.events.recent(n))
}

// RunKuma pushes health to an Uptime Kuma push monitor every minute: up when
// every enrolled node has polled within the last 90 s.
func (s *Server) RunKuma(ctx context.Context) {
	if s.cfg.KumaPushURL == "" {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		_, nodes := s.Status()
		status, down := "up", []string{}
		for _, n := range nodes {
			if !n.Healthy {
				status, down = "down", append(down, n.ID)
			}
		}
		if len(nodes) == 0 {
			status, down = "down", []string{"no nodes"}
		}
		msg := "all nodes polling"
		if len(down) > 0 {
			msg = "not polling: " + strings.Join(down, ",")
		}
		u := s.cfg.KumaPushURL + "?status=" + status + "&msg=" + url.QueryEscape(msg)
		if req, err := http.NewRequestWithContext(ctx, "GET", u, nil); err == nil {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
