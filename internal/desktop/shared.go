package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/gw"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// --- loopback UI gate -----------------------------------------------------------

const sessionCookie = "bouncer_desktop"

// uiServer serves an admin UI on a loopback port for the desktop window.
// The backend trusts a bearer token, which turns off its CSRF checks, so the
// gate stands in for them: only the desktop window holds the session cookie
// (from the one-time URL), the Host must be this listener (no DNS
// rebinding), and writes must come from this origin.
type uiServer struct {
	ln   net.Listener
	srv  *http.Server
	key  string
	done chan struct{}
}

func startUI(addr string, bearer string, next http.Handler) (*uiServer, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	u := &uiServer{ln: ln, key: randHex(32), done: make(chan struct{})}
	u.srv = &http.Server{Handler: u.gate(bearer, next), ReadHeaderTimeout: 10 * time.Second}
	go func() { defer close(u.done); u.srv.Serve(ln) }()
	return u, nil
}

func (u *uiServer) host() string { return u.ln.Addr().String() }

// URL is the one-time entry URL for the desktop window.
func (u *uiServer) URL() string { return "http://" + u.host() + "/?" + sessionCookie + "=" + u.key }

func (u *uiServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	u.srv.Shutdown(ctx)
	<-u.done
}

func (u *uiServer) gate(bearer string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != u.host() && r.Host != strings.Replace(u.host(), "127.0.0.1", "localhost", 1) {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if k := r.URL.Query().Get(sessionCookie); k != "" {
			if subtle.ConstantTimeCompare([]byte(k), []byte(u.key)) != 1 {
				http.Error(w, "bad session", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: u.key, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			q := r.URL.Query()
			q.Del(sessionCookie)
			http.Redirect(w, r, (&url.URL{Path: r.URL.Path, RawQuery: q.Encode()}).String(), http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(u.key)) != 1 {
			http.Error(w, "open this page from Bouncer Desktop", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			site := r.Header.Get("Sec-Fetch-Site")
			origin := r.Header.Get("Origin")
			if (site != "" && site != "same-origin") || (origin != "" && origin != "http://"+r.Host) {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
		}
		r.Header.Del("Cookie")
		r.Header.Del("Tailscale-User-Login")
		r.Header.Del("Authorization")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		next.ServeHTTP(w, r)
	})
}

// --- admin API client -----------------------------------------------------------

// adminClient calls a control plane's /v1/admin API.
type adminClient struct {
	base  string
	token string
	http  *http.Client
}

func newAdminClient(base, token string, hc *http.Client) *adminClient {
	if hc == nil {
		// Own transport, so closing the engine closes its keep-alive connections.
		hc = &http.Client{Timeout: 30 * time.Second, Transport: http.DefaultTransport.(*http.Transport).Clone()}
	}
	return &adminClient{base: strings.TrimRight(base, "/"), token: token, http: hc}
}

// HTTPError is a non-2xx answer from a control plane.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("control plane: %d %s", e.Status, e.Msg) }

func (c *adminClient) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &HTTPError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(msg))}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

type statusDoc struct {
	BundleVersion int64           `json:"bundle_version"`
	Nodes         []cp.NodeStatus `json:"nodes"`
	Revocations   gw.Revocations  `json:"revocations"`
}

func (c *adminClient) status(ctx context.Context) (statusDoc, error) {
	var s statusDoc
	return s, c.call(ctx, "GET", "/v1/admin/status", nil, &s)
}

func (c *adminClient) events(ctx context.Context, n int) ([]gw.Event, error) {
	var ev []gw.Event
	return ev, c.call(ctx, "GET", fmt.Sprintf("/v1/admin/events?limit=%d", n), nil, &ev)
}

func (c *adminClient) tokens(ctx context.Context) ([]cp.TokenRecord, error) {
	var t []cp.TokenRecord
	return t, c.call(ctx, "GET", "/v1/admin/tokens", nil, &t)
}

func (c *adminClient) bundle(ctx context.Context) (*gw.Signed, error) {
	var s gw.Signed
	err := c.call(ctx, "GET", "/v1/admin/bundle", nil, &s)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return nil, nil
	}
	return &s, err
}

func (c *adminClient) mint(ctx context.Context, req cp.MintRequest) (string, cp.TokenRecord, error) {
	var out struct {
		Token  string         `json:"token"`
		Record cp.TokenRecord `json:"record"`
	}
	err := c.call(ctx, "POST", "/v1/admin/tokens", req, &out)
	return out.Token, out.Record, err
}

func (c *adminClient) extend(ctx context.Context, id string, add time.Duration) (cp.TokenRecord, error) {
	var out struct {
		Record cp.TokenRecord `json:"record"`
	}
	err := c.call(ctx, "POST", "/v1/admin/tokens/extend", cp.ExtendTokenRequest{ID: id, AddSeconds: int64(add.Seconds())}, &out)
	return out.Record, err
}

func (c *adminClient) revoke(ctx context.Context, req cp.RevokeRequest, on bool) error {
	path := "/v1/admin/restore"
	if on {
		path = "/v1/admin/revoke"
	}
	return c.call(ctx, "POST", path, req, nil)
}

// killAll revokes every unexpired token that is not revoked yet.
func (c *adminClient) killAll(ctx context.Context) (int, error) {
	recs, err := c.tokens(ctx)
	if err != nil {
		return 0, err
	}
	st, err := c.status(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range recs {
		if _, done := st.Revocations.Tokens[t.ID]; done || !t.Expires.After(time.Now()) {
			continue
		}
		if err := c.revoke(ctx, cp.RevokeRequest{Kind: "token", Value: t.ID}, true); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// unverifiedBundle decodes a bundle's payload without checking its signature.
// Only for display (reverse URLs in a Quick Mint command), never for sealing.
func unverifiedBundle(s *gw.Signed) (*gw.Bundle, error) {
	var b gw.Bundle
	return &b, json.Unmarshal(s.Payload, &b)
}

// initCommand is the one-line box bootstrap for a token.
func initCommand(b *gw.Bundle, token string) string {
	for _, n := range b.Nodes {
		if n.ReverseURL != "" {
			return "curl -fsSL " + strings.TrimRight(n.ReverseURL, "/") + "/t/" + token + "/init | bash && source ~/.bouncer.env"
		}
	}
	return ""
}

// --- health and alarm poller ----------------------------------------------------

// Health is what the tray dot shows.
type Health string

const (
	HealthOK       Health = "ok"       // green
	HealthDegraded Health = "degraded" // amber: no nodes, or a node is not polling
	HealthAlarm    Health = "alarm"    // red: an alarm in the last 10 minutes
	HealthOffline  Health = "offline"  // red: the control plane does not answer
)

// Status is a profile's current health.
type Status struct {
	Profile       string    `json:"profile"`
	Mode          Mode      `json:"mode"`
	Health        Health    `json:"health"`
	BundleVersion int64     `json:"bundle_version"`
	NodesHealthy  int       `json:"nodes_healthy"`
	NodesTotal    int       `json:"nodes_total"`
	LastAlarm     time.Time `json:"last_alarm,omitzero"`
	Err           string    `json:"error,omitempty"`
	CheckedAt     time.Time `json:"checked_at,omitzero"`
}

// Alarm is one stray, leak or canary event for a native notification.
type Alarm struct {
	Profile string   `json:"profile"`
	Event   gw.Event `json:"event"`
}

// Title and Body format a notification.
func (a Alarm) Title() string {
	kind := a.Event.Kind
	if len(a.Event.Stray) > 0 && kind != "canary" && kind != "leak" {
		kind = "stray"
	}
	return "Bouncer alarm: " + kind
}

func (a Alarm) Body() string {
	where := a.Event.Project
	if a.Event.Box != "" {
		where += "/" + a.Event.Box
	}
	s := fmt.Sprintf("%s on %s → %s", where, a.Event.Node, a.Event.Host)
	if len(a.Event.Stray) > 0 {
		s += " (placeholders " + strings.Join(a.Event.Stray, ", ") + ")"
	}
	return s
}

type eventKey struct {
	ts                     time.Time
	node, kind, host, tokn string
}

// poller checks status and events every interval and reports new alarms.
// The first poll sets a baseline, so alarms raised before the profile
// opened are not re-announced.
type poller struct {
	profile  Profile
	api      *adminClient
	interval time.Duration
	notify   func(Alarm)

	mu     sync.Mutex
	status Status
	cancel context.CancelFunc
	done   chan struct{}
	kick   chan struct{}
}

func startPoller(p Profile, api *adminClient, interval time.Duration, notify func(Alarm)) *poller {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	pl := &poller{profile: p, api: api, interval: interval, notify: notify, cancel: cancel,
		done: make(chan struct{}), kick: make(chan struct{}, 1),
		status: Status{Profile: p.ID, Mode: p.Mode, Health: HealthOffline, Err: "not checked yet"}}
	go pl.run(ctx)
	return pl
}

func (pl *poller) Status() Status {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	return pl.status
}

// Poke asks for a poll now.
func (pl *poller) Poke() {
	select {
	case pl.kick <- struct{}{}:
	default:
	}
}

func (pl *poller) stop() {
	pl.cancel()
	<-pl.done
}

func (pl *poller) run(ctx context.Context) {
	defer close(pl.done)
	seen := map[eventKey]bool{}
	var newest time.Time
	first := true
	t := time.NewTicker(pl.interval)
	defer t.Stop()
	for {
		pl.once(ctx, seen, &newest, first)
		first = false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-pl.kick:
		}
	}
}

func (pl *poller) once(ctx context.Context, seen map[eventKey]bool, newest *time.Time, baseline bool) {
	ctx, cancel := context.WithTimeout(ctx, pl.interval+10*time.Second)
	defer cancel()
	now := time.Now()
	st, err := pl.api.status(ctx)
	var events []gw.Event
	if err == nil {
		events, err = pl.api.events(ctx, 500)
	}
	pl.mu.Lock()
	cur := pl.status
	cur.CheckedAt = now
	if err != nil {
		if ctx.Err() == nil {
			cur.Health, cur.Err = HealthOffline, err.Error()
			pl.status = cur
		}
		pl.mu.Unlock()
		return
	}
	cur.Err, cur.BundleVersion, cur.NodesTotal, cur.NodesHealthy = "", st.BundleVersion, len(st.Nodes), 0
	for _, n := range st.Nodes {
		if n.Healthy {
			cur.NodesHealthy++
		}
	}
	var fresh []Alarm
	// Events come newest first; announce oldest first.
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		k := eventKey{e.TS, e.Node, e.Kind, e.Host, e.TokenID}
		if !e.Alarm() || seen[k] {
			continue
		}
		seen[k] = true
		if e.TS.After(cur.LastAlarm) {
			cur.LastAlarm = e.TS
		}
		if !baseline {
			fresh = append(fresh, Alarm{Profile: pl.profile.ID, Event: e})
		}
		if e.TS.After(*newest) {
			*newest = e.TS
		}
	}
	if len(seen) > 5000 {
		for k := range seen {
			if k.ts.Before(newest.Add(-time.Hour)) {
				delete(seen, k)
			}
		}
	}
	switch {
	case !cur.LastAlarm.IsZero() && now.Sub(cur.LastAlarm) < 10*time.Minute:
		cur.Health = HealthAlarm
	case cur.NodesTotal == 0 || cur.NodesHealthy < cur.NodesTotal:
		cur.Health = HealthDegraded
	default:
		cur.Health = HealthOK
	}
	pl.status = cur
	pl.mu.Unlock()
	if pl.notify != nil {
		for _, a := range fresh {
			pl.notify(a)
		}
	}
}
