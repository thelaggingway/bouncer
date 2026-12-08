package cp_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/engine"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/testkit"
)

const login = "admin@example.com"

// Synthetic values. A real-looking value would trip secret scanners.
const (
	valueA  = "webadmin-FAKE-value-A-0123456789"
	valueA2 = "webadmin-FAKE-value-A-rotated-987"
	valueB  = "webadmin-FAKE-value-B-abcdefghij"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type webAdmin struct {
	t       *testing.T
	k       *testkit.Kit
	srv     *cp.Server
	ts      *httptest.Server
	dataDir string
	logs    *syncBuf
	admin   ed25519.PrivateKey
	csrf    string
}

func newWebAdmin(t *testing.T, enabled bool) *webAdmin {
	k := testkit.New(t)
	pub, admin, _ := ed25519.GenerateKey(rand.Reader)
	w := &webAdmin{t: t, k: k, dataDir: t.TempDir(), logs: &syncBuf{}, admin: admin}
	cfg := cp.Config{DataDir: w.dataDir, AdminKey: pub, ControlKey: k.Control, AllowedLogins: []string{login},
		AdminToken: adminToken, Log: slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if enabled {
		cfg.AdminSigningKey = admin
	}
	srv, err := cp.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	w.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(w.ts.Close)
	return w
}

// get fetches a page as the signed-in Tailscale user (httptest dials loopback).
func (w *webAdmin) get(path string) (int, string) {
	r, _ := http.NewRequest("GET", w.ts.URL+path, nil)
	r.Header.Set("Tailscale-User-Login", login)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if m := regexp.MustCompile(`name=csrf value="([0-9a-f]+)"`).FindStringSubmatch(string(body)); m != nil {
		w.csrf = m[1]
	}
	return resp.StatusCode, string(body)
}

// post submits a form like a same-origin browser would, without following redirects.
func (w *webAdmin) post(path string, form url.Values, hdr map[string]string) *http.Response {
	if _, ok := form["csrf"]; !ok && w.csrf != "" {
		form.Set("csrf", w.csrf)
	}
	r, _ := http.NewRequest("POST", w.ts.URL+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Tailscale-User-Login", login)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp
}

// do posts and returns the flash message it redirects to.
func (w *webAdmin) do(path string, form url.Values) string {
	w.t.Helper()
	resp := w.post(path, form, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		w.t.Fatalf("POST %s: %d", path, resp.StatusCode)
	}
	u, _ := url.Parse(resp.Header.Get("Location"))
	msg := u.Query().Get("msg")
	if strings.HasPrefix(msg, "Failed") {
		w.t.Fatalf("POST %s: %s", path, msg)
	}
	return msg
}

func (w *webAdmin) bundle() *gw.Bundle {
	var s gw.Signed
	r, _ := http.NewRequest("GET", w.ts.URL+"/v1/admin/bundle", nil)
	r.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&s)
	b, err := gw.OpenBundle(&s, w.admin.Public().(ed25519.PublicKey))
	if err != nil {
		w.t.Fatalf("stored bundle does not verify under the admin key: %v", err)
	}
	return b
}

// noValues fails if any synthetic value appears in s.
func noValues(t *testing.T, where, s string) {
	t.Helper()
	for _, v := range []string{valueA, valueA2, valueB} {
		if strings.Contains(s, v) {
			t.Fatalf("%s contains a secret value", where)
		}
	}
}

// bootstrap creates the bundle from the web, then enrolls the kit's node the
// way gwctl would (directly in the bundle; node keys never come from a browser).
func (w *webAdmin) bootstrap() {
	w.get("/admin")
	w.do("/admin/init", url.Values{})
	if err := w.srv.Edit(func(b *gw.Bundle) error {
		b.Nodes = append(b.Nodes, gw.Node{ID: testkit.NodeID, PublicKey: w.k.NodePub[:],
			ProxyURL: "https://gw-node-1.example.com:8443", ReverseURL: "https://gw-node-1.example.com"})
		return nil
	}); err != nil {
		w.t.Fatal(err)
	}
	w.get("/admin")
}

func TestWebAdminDisabledByDefault(t *testing.T) {
	w := newWebAdmin(t, false)
	for _, path := range []string{"/admin"} {
		if code, _ := w.get(path); code != http.StatusNotFound {
			t.Errorf("GET %s = %d with web admin off, want 404", path, code)
		}
	}
	for _, action := range []string{"secret", "secret-delete", "project", "project-delete", "grants", "mint", "init"} {
		resp := w.post("/admin/"+action, url.Values{"name": {"X_KEY"}, "value": {valueA}, "csrf": {"x"}}, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST /admin/%s = %d with web admin off", action, resp.StatusCode)
		}
	}
	if err := w.srv.Edit(func(*gw.Bundle) error { return nil }); err == nil {
		t.Error("Edit worked without the admin key")
	}
	if _, body := w.get("/"); strings.Contains(body, `href="/admin"`) {
		t.Error("dashboard links to the admin page with web admin off")
	}
	// Mismatched keys are refused at startup.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := cp.Open(cp.Config{DataDir: t.TempDir(), AdminKey: pub, ControlKey: w.k.Control, AdminSigningKey: other}); err == nil {
		t.Error("gwcp started with an --admin-key that does not match --admin-pub")
	}
}

func TestWebAdminAuthAndCSRF(t *testing.T) {
	w := newWebAdmin(t, true)
	w.bootstrap()
	form := func() url.Values {
		return url.Values{"name": {"GH_TOKEN"}, "value": {valueA}, "mode": {"set"}}
	}
	cases := map[string]struct {
		form url.Values
		hdr  map[string]string
	}{
		"no login":          {form(), map[string]string{"Tailscale-User-Login": ""}},
		"unknown login":     {form(), map[string]string{"Tailscale-User-Login": "mallory@example.com"}},
		"cross-site":        {form(), map[string]string{"Sec-Fetch-Site": "cross-site"}},
		"no fetch metadata": {form(), map[string]string{"Sec-Fetch-Site": ""}},
		"foreign origin":    {form(), map[string]string{"Sec-Fetch-Site": "", "Origin": "https://evil.example.com"}},
		"bad csrf token":    {url.Values{"name": {"GH_TOKEN"}, "value": {valueA}, "csrf": {"00"}}, nil},
		"missing csrf":      {url.Values{"name": {"GH_TOKEN"}, "value": {valueA}, "csrf": {""}}, nil},
	}
	for name, c := range cases {
		resp := w.post("/admin/secret", c.form, c.hdr)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, resp.StatusCode)
		}
	}
	if w.bundle().Secret("GH_TOKEN") != nil {
		t.Fatal("a refused request changed the bundle")
	}
	// A same-origin form without Sec-Fetch-Site but with a matching Origin is fine.
	u, _ := url.Parse(w.ts.URL)
	resp := w.post("/admin/secret", form(), map[string]string{"Sec-Fetch-Site": "", "Origin": "http://" + u.Host})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || w.bundle().Secret("GH_TOKEN") == nil {
		t.Fatalf("same-origin POST with Origin: %d", resp.StatusCode)
	}
}

func TestWebAdminSecrets(t *testing.T) {
	w := newWebAdmin(t, true)
	w.bootstrap()
	v0 := w.bundle().Version

	// Add: explicit policy.
	msg := w.do("/admin/secret", url.Values{"name": {"BILLING_KEY"}, "value": {valueA}, "mode": {"set"},
		"hosts": {"api.billing.example.com, *.billing.example.com"}, "prefix": {"sk_live_"},
		"base_url": {"https://api.billing.example.com"}, "methods": {"get,post"}})
	if !strings.Contains(msg, "sk_live_gwph_BILLING_KEY") {
		t.Errorf("flash = %q", msg)
	}
	// Add: known name with default hosts, and a canary.
	w.do("/admin/secret", url.Values{"name": {"GH_TOKEN"}, "value": {valueB}, "mode": {"set"}})
	w.do("/admin/secret", url.Values{"name": {"DECOY_KEY"}, "value": {"decoy-FAKE-0123456789"}, "mode": {"set"},
		"hosts": {"api.example.com"}, "canary": {"on"}})

	b := w.bundle()
	sec := b.Secret("BILLING_KEY")
	if b.Version != v0+3 || sec == nil || sec.Version != 1 || sec.Prefix != "sk_live_" || sec.BaseURL != "https://api.billing.example.com" ||
		strings.Join(sec.Hosts, ",") != "api.billing.example.com,*.billing.example.com" || strings.Join(sec.Methods, ",") != "GET,POST" {
		t.Fatalf("bundle v%d secret = %+v", b.Version, sec)
	}
	if gh := b.Secret("GH_TOKEN"); gh == nil || !gw.HostMatches("api.github.com", gh.Hosts) {
		t.Fatalf("GH_TOKEN did not get its default hosts: %+v", gh)
	}
	if !b.Secret("DECOY_KEY").Canary {
		t.Error("canary flag not saved")
	}
	// The node can unseal exactly the value typed into the form.
	st := engine.NewState(b, nil, testkit.NodeID, w.k.NodePub, w.k.NodePriv)
	if got := st.Secrets["BILLING_KEY"].Value; got != valueA {
		t.Fatalf("node unsealed %d bytes, not the saved value", len(got))
	}

	// Rotate: new value, same policy and placeholder, version bumps.
	w.get("/admin")
	w.do("/admin/secret", url.Values{"name": {"BILLING_KEY"}, "value": {valueA2}, "mode": {"rotate"}, "hosts": {"ignored.example.com"}})
	b = w.bundle()
	sec = b.Secret("BILLING_KEY")
	if sec.Version != 2 || sec.Placeholder() != "sk_live_gwph_BILLING_KEY" || sec.Hosts[0] != "api.billing.example.com" {
		t.Fatalf("after rotate: %+v", sec)
	}
	st = engine.NewState(b, nil, testkit.NodeID, w.k.NodePub, w.k.NodePriv)
	if st.Secrets["BILLING_KEY"].Value != valueA2 {
		t.Fatal("rotation did not reach the node")
	}

	// Bad input never touches the bundle.
	for name, form := range map[string]url.Values{
		"placeholder as value": {"name": {"X_KEY"}, "value": {"gw_ph_X_KEY"}, "hosts": {"api.example.com"}},
		"short value":          {"name": {"X_KEY"}, "value": {"short"}, "hosts": {"api.example.com"}},
		"no hosts":             {"name": {"X_KEY"}, "value": {valueA}},
		"bad host":             {"name": {"X_KEY"}, "value": {valueA}, "hosts": {"https://api.example.com/x"}},
		"bad name":             {"name": {"lower"}, "value": {valueA}, "hosts": {"api.example.com"}},
		"rotate unknown":       {"name": {"NOPE_KEY"}, "value": {valueA}, "mode": {"rotate"}},
	} {
		before := w.bundle().Version
		form.Set("csrf", w.csrf)
		resp := w.post("/admin/secret", form, nil)
		resp.Body.Close()
		if loc := resp.Header.Get("Location"); !strings.Contains(loc, "Failed") || w.bundle().Version != before {
			t.Errorf("%s: accepted (%s)", name, loc)
		}
		noValues(t, name+" redirect", resp.Header.Get("Location"))
	}

	// The page lists policy and placeholders but never a value or ciphertext.
	code, page := w.get("/admin")
	if code != 200 || !strings.Contains(page, "sk_live_gwph_BILLING_KEY") || !strings.Contains(page, "api.billing.example.com") {
		t.Fatalf("admin page missing secret metadata (%d)", code)
	}
	noValues(t, "admin page", page)
	if strings.Contains(page, gw.B64.EncodeToString(sec.Sealed[testkit.NodeID])) {
		t.Error("admin page renders ciphertext")
	}
	if !strings.Contains(page, `type=password`) || !strings.Contains(page, `id=toggle`) {
		t.Error("value field lacks the hidden-by-default input with a show/hide toggle")
	}

	// Delete removes the secret and its grants.
	w.do("/admin/project", url.Values{"name": {"project-a"}})
	w.do("/admin/grants", url.Values{"project": {"project-a"}, "secret": {"BILLING_KEY", "GH_TOKEN"}})
	w.do("/admin/secret-delete", url.Values{"name": {"BILLING_KEY"}})
	b = w.bundle()
	if b.Secret("BILLING_KEY") != nil || strings.Join(b.Project("project-a").Secrets, ",") != "GH_TOKEN" {
		t.Fatalf("delete left %v / %v", b.Secret("BILLING_KEY"), b.Project("project-a").Secrets)
	}

	// No value anywhere the server writes or answers.
	noValues(t, "server logs", w.logs.String())
	filepath.WalkDir(w.dataDir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			data, _ := os.ReadFile(p)
			noValues(t, p, string(data))
		}
		return nil
	})
	for _, path := range []string{"/v1/admin/bundle", "/v1/admin/status", "/v1/admin/events", "/v1/admin/tokens", "/"} {
		r, _ := http.NewRequest("GET", w.ts.URL+path, nil)
		r.Header.Set("Authorization", "Bearer "+adminToken)
		resp, _ := http.DefaultClient.Do(r)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		noValues(t, path, string(body))
	}
}

func TestWebAdminFoldersAndMint(t *testing.T) {
	w := newWebAdmin(t, true)
	w.bootstrap()
	w.do("/admin/secret", url.Values{"name": {"GH_TOKEN"}, "value": {valueA}, "mode": {"set"}})
	w.do("/admin/secret", url.Values{"name": {"SEARCH_KEY"}, "value": {valueB}, "mode": {"set"}, "hosts": {"api.search.example.com"}})
	w.do("/admin/secret", url.Values{"name": {"DECOY_KEY"}, "value": {"decoy-FAKE-0123456789"}, "mode": {"set"},
		"hosts": {"api.example.com"}, "canary": {"on"}})

	w.do("/admin/project", url.Values{"name": {"provider-a"}})
	w.do("/admin/grants", url.Values{"project": {"provider-a"}, "secret": {"GH_TOKEN", "SEARCH_KEY", "DECOY_KEY"}})
	w.do("/admin/project", url.Values{"name": {"provider-b"}, "clone": {"provider-a"}})
	w.do("/admin/grants", url.Values{"project": {"provider-b"}, "secret": {"SEARCH_KEY"}}) // ungrant two
	b := w.bundle()
	if got := strings.Join(b.Project("provider-a").Secrets, ","); got != "DECOY_KEY,GH_TOKEN,SEARCH_KEY" {
		t.Errorf("provider-a grants = %s", got)
	}
	if got := strings.Join(b.Project("provider-b").Secrets, ","); got != "SEARCH_KEY" {
		t.Errorf("provider-b grants after clone + ungrant = %s", got)
	}
	if len(b.Secrets) != 3 {
		t.Errorf("cloning duplicated secrets: %d", len(b.Secrets))
	}
	// The matrix shows ticks matching the grants.
	_, page := w.get("/admin")
	if !strings.Contains(page, `aria-label="grant SEARCH_KEY to provider-b" checked`) ||
		strings.Contains(page, `aria-label="grant GH_TOKEN to provider-b" checked`) {
		t.Error("grant matrix does not reflect the bundle")
	}
	// Bad folder edits fail without changing anything.
	for name, c := range map[string][2]any{
		"duplicate":     {"/admin/project", url.Values{"name": {"provider-a"}}},
		"bad name":      {"/admin/project", url.Values{"name": {"Bad Name"}}},
		"clone unknown": {"/admin/project", url.Values{"name": {"x"}, "clone": {"nope"}}},
		"grant unknown": {"/admin/grants", url.Values{"project": {"provider-a"}, "secret": {"NOPE"}}},
	} {
		before := w.bundle().Version
		form := c[1].(url.Values)
		form.Set("csrf", w.csrf)
		resp := w.post(c[0].(string), form, nil)
		resp.Body.Close()
		if !strings.Contains(resp.Header.Get("Location"), "Failed") || w.bundle().Version != before {
			t.Errorf("%s: accepted", name)
		}
	}

	// Mint from the dashboard: one-time page with the env block.
	resp := w.post("/admin/mint", url.Values{"project": {"provider-a"}, "box": {"box-1"}, "ttl": {"8h"}}, nil)
	page2, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(page2)
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mint page %d, cache %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	tok := regexp.MustCompile(`GW_TOKEN=(gwt1\.[A-Za-z0-9_.-]+)`).FindStringSubmatch(html)
	if tok == nil {
		t.Fatal("no token on the mint page")
	}
	for _, want := range []string{"GW_PROJECT=provider-a", `GW_PROXY_NODES=&#34;https://gw-node-1.example.com:8443&#34;`,
		`GW_REVERSE_NODES=&#34;https://gw-node-1.example.com&#34;`, "GH_TOKEN=gw_ph_GH_TOKEN", "SEARCH_KEY=gw_ph_SEARCH_KEY", "Copy env block"} {
		if !strings.Contains(html, want) {
			t.Errorf("mint page missing %q", want)
		}
	}
	if strings.Contains(html, "DECOY_KEY=") {
		t.Error("env block exposes the canary's placeholder")
	}
	noValues(t, "mint page", html)
	// The token is valid for that folder and box, with the chosen lifetime.
	st := engine.NewState(w.bundle(), nil, testkit.NodeID, w.k.NodePub, w.k.NodePriv)
	c, err := st.Authenticate(tok[1], time.Now())
	if err != nil || c.Project != "provider-a" || c.Box != "box-1" || c.Expires-c.IssuedAt != 8*3600 {
		t.Fatalf("minted token: %+v %v", c, err)
	}
	// It is never stored or logged, and the dashboard shows only its id.
	if strings.Contains(w.logs.String(), tok[1]) {
		t.Error("token logged")
	}
	filepath.WalkDir(w.dataDir, func(p string, d os.DirEntry, _ error) error {
		if data, _ := os.ReadFile(p); !d.IsDir() && bytes.Contains(data, []byte(tok[1])) {
			t.Errorf("token stored in %s", p)
		}
		return nil
	})
	if _, dash := w.get("/"); !strings.Contains(dash, c.ID) || strings.Contains(dash, tok[1]) {
		t.Error("dashboard should list the token id, never the token")
	}

	// Deleting a folder kills its tokens.
	w.get("/admin")
	w.do("/admin/project-delete", url.Values{"name": {"provider-a"}})
	st = engine.NewState(w.bundle(), nil, testkit.NodeID, w.k.NodePub, w.k.NodePriv)
	if _, err := st.Authenticate(tok[1], time.Now()); err == nil {
		t.Error("token still valid after its folder was deleted")
	}
}

// TestWebAdminBearerAutomation: the --admin-token bearer can drive the same
// endpoints without a browser session (scripts), CSRF does not apply to it.
func TestWebAdminBearerAutomation(t *testing.T) {
	w := newWebAdmin(t, true)
	w.bootstrap()
	form := url.Values{"name": {"GH_TOKEN"}, "value": {valueA}, "mode": {"set"}}
	r, _ := http.NewRequest("POST", w.ts.URL+"/admin/secret", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+adminToken)
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || w.bundle().Secret("GH_TOKEN") == nil {
		t.Fatalf("bearer POST: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A bundle that fails to persist must not be served: otherwise nodes would run
// a change the request reported as failed, and a later edit would save it.
func TestWebAdminFailedSaveIsNotServed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	w := newWebAdmin(t, true)
	w.bootstrap()
	before := w.bundle().Version
	if err := os.Chmod(w.dataDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(w.dataDir, 0o700) })
	err := w.srv.Edit(func(b *gw.Bundle) error { b.Projects = append(b.Projects, gw.Project{Name: "unsaved"}); return nil })
	if err == nil {
		t.Fatal("edit succeeded although the state file is not writable")
	}
	b := w.bundle()
	if b.Version != before || b.Project("unsaved") != nil {
		t.Fatalf("server serves v%d with the unsaved folder; want v%d", b.Version, before)
	}
}
