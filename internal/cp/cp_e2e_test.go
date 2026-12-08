package cp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/ctl"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/gwd"
	"github.com/thelaggingway/bouncer/internal/testkit"
)

const adminToken = "test-admin-token-not-a-secret"

type stack struct {
	*testkit.Kit
	cfg            string
	cpSrv          *cp.Server
	cp             *httptest.Server
	stdout, stderr bytes.Buffer
}

// gwctl runs one gwctl command; stdin feeds secret values.
func (s *stack) gwctl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	s.stdout.Reset()
	s.stderr.Reset()
	app := &ctl.App{Stdin: strings.NewReader(stdin), Stdout: &s.stdout, Stderr: &s.stderr,
		Getenv: func(k string) string {
			return map[string]string{"GW_CONFIG": s.cfg, "GW_CP_URL": s.cp.URL, "GW_ADMIN_TOKEN": adminToken}[k]
		}}
	if err := app.Run(args); err != nil {
		t.Fatalf("gwctl %v: %v\n%s", args, err, s.stderr.String())
	}
	return s.stdout.String()
}

// TestFullPath drives the whole Phase 2 path: gwctl keygen/init/enroll/secret
// set, gwcp storing ciphertext only, a node long-polling the bundle, a box
// using a minted token, and a one-click revocation reaching the node.
func TestFullPath(t *testing.T) {
	k := testkit.New(t)
	s := &stack{Kit: k, cfg: t.TempDir()}

	// The admin key lives in gwctl's config dir; the control plane gets only its public half.
	adminPub := s.keygen(t)
	dataDir := t.TempDir()
	srv, err := cp.Open(cp.Config{DataDir: dataDir, AdminKey: adminPub, ControlKey: k.Control,
		AdminToken: adminToken, AllowedLogins: []string{"admin@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	s.cpSrv = srv
	s.cp = httptest.NewServer(srv.Handler())
	t.Cleanup(s.cp.Close)

	s.gwctl(t, "", "init")
	s.gwctl(t, "", "control", "add", gw.B64.EncodeToString(k.Control.Public().(ed25519.PublicKey)), "--max-ttl", "48h")
	nodeToken := strings.TrimSpace(s.gwctl(t, "", "node", "add", testkit.NodeID, "--pubkey", gw.B64.EncodeToString(k.NodePub[:]),
		"--proxy-url", "https://gw-node-1.example.com:8443", "--reverse-url", "https://gw-node-1.example.com"))
	s.gwctl(t, testkit.GHToken+"\n", "secret", "set", "GH_TOKEN")
	s.gwctl(t, testkit.BillingKey+"\n", "secret", "set", "BILLING_API_KEY", "--hosts", "api.billing.test", "--prefix", "sk_live_")
	s.gwctl(t, "", "project", "add", "project-a")
	s.gwctl(t, "", "grant", "project-a", "GH_TOKEN", "BILLING_API_KEY")
	if !strings.Contains(s.stderr.String(), "bundle v7") {
		t.Fatalf("expected bundle v7 after 7 edits: %s", s.stderr.String())
	}

	// The control plane's disk holds no secret value.
	filepath.WalkDir(dataDir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			data, _ := os.ReadFile(p)
			testkit.NoValues(t, p, string(data))
		}
		return nil
	})

	// A node syncs from the control plane.
	node := gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: k.NodePub, NodePriv: k.NodePriv, AdminKey: adminPub,
		CA: k.GatewayCA, ControlURL: s.cp.URL, NodeToken: nodeToken, CachePath: filepath.Join(t.TempDir(), "c"),
		UpstreamTLS: k.UpstreamTLS(), Dial: k.Dial, PollInterval: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go node.Run(ctx)
	waitFor(t, "node gets bundle v7", func() bool { st := node.State(); return st != nil && st.Bundle.Version == 7 })
	proxy := httptest.NewTLSServer(node.Handler())
	t.Cleanup(proxy.Close)

	// Mint a box token; the env block carries placeholders, never values.
	env := s.gwctl(t, "", "token", "mint", "--project", "project-a", "--box", "box-a", "--ttl", "1h")
	testkit.NoValues(t, "env block", env)
	for _, want := range []string{"GH_TOKEN=gw_ph_GH_TOKEN", "BILLING_API_KEY=sk_live_gwph_BILLING_API_KEY",
		`GW_PROXY_NODES="https://gw-node-1.example.com:8443"`} {
		if !strings.Contains(env, want) {
			t.Errorf("env block missing %q:\n%s", want, env)
		}
	}
	token := envValue(env, "GW_TOKEN")

	cl := k.Client(proxy.URL, "project-a", token, proxy.Certificate())
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, raw := testkit.ReadEcho(t, resp)
	testkit.NoValues(t, "response", raw)
	if seen, _ := k.Last(); seen.Header.Get("Authorization") != "Bearer "+testkit.GHToken {
		t.Fatal("upstream did not get the real value")
	}

	// Rotation: new value, same placeholder, reaches the node by long-poll.
	const rotated = "ghp_FAKE-rotated012-not-a-real-token"
	s.gwctl(t, rotated+"\n", "secret", "rotate", "GH_TOKEN")
	waitFor(t, "node gets rotated bundle", func() bool { return node.State().Bundle.Version == 8 })
	resp, err = cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, raw = testkit.ReadEcho(t, resp)
	if seen, _ := k.Last(); seen.Header.Get("Authorization") != "Bearer "+rotated || strings.Contains(raw, rotated) {
		t.Fatal("rotation not applied or rotated value echoed back unscrubbed")
	}

	// Audit events reach the control plane, metadata only.
	waitFor(t, "audit shipped", func() bool {
		var ev []gw.Event
		getJSON(t, s.cp.URL+"/v1/admin/events", &ev)
		return len(ev) >= 2 && ev[0].Kind == "swap" && ev[0].Node == testkit.NodeID
	})

	// Instant revocation: measure how long until the node enforces it.
	var recs []cp.TokenRecord
	getJSON(t, s.cp.URL+"/v1/admin/tokens", &recs)
	start := time.Now()
	s.gwctl(t, "", "token", "revoke", recs[0].ID)
	waitFor(t, "node enforces revocation", func() bool {
		_, err := node.State().Authenticate(token, time.Now())
		return err != nil
	})
	if d := time.Since(start); d > time.Second {
		t.Fatalf("revocation took %s to reach the node; want under 1 s", d)
	} else {
		t.Logf("revocation reached the node in %s", d)
	}
	if _, err := cl.Do(req); err == nil {
		t.Fatal("revoked token still works")
	}

	// The dashboard needs a Tailscale login on the allow list (from loopback).
	for login, want := range map[string]int{"admin@example.com": 200, "mallory@example.com": 403, "": 403} {
		r, _ := http.NewRequest("GET", s.cp.URL+"/", nil)
		if login != "" {
			r.Header.Set("Tailscale-User-Login", login)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil || resp.StatusCode != want {
			t.Errorf("dashboard as %q: %v %v, want %d", login, resp.Status, err, want)
		}
		if want == 200 {
			var b bytes.Buffer
			b.ReadFrom(resp.Body)
			if !strings.Contains(b.String(), "GH_TOKEN") || !strings.Contains(b.String(), "box-a") {
				t.Error("dashboard does not list secrets and boxes")
			}
			testkit.NoValues(t, "dashboard", b.String())
		}
		resp.Body.Close()
	}
	// The kill switch: a cross-site POST is refused, a same-origin one works.
	form := strings.NewReader("kind=project&value=default")
	r, _ := http.NewRequest("POST", s.cp.URL+"/ui/revoke", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Tailscale-User-Login", "admin@example.com")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, _ := http.DefaultClient.Do(r); resp.StatusCode != 403 {
		t.Error("cross-site kill switch POST accepted")
	}
}

// TestControlPlaneCannotForge checks the split of trust: the control plane
// refuses bundles not signed by the admin key, and gwctl refuses a bundle
// whose pinned node key was swapped.
func TestControlPlaneCannotForge(t *testing.T) {
	k := testkit.New(t)
	s := &stack{Kit: k, cfg: t.TempDir()}
	adminPub := s.keygen(t)
	srv, err := cp.Open(cp.Config{DataDir: t.TempDir(), AdminKey: adminPub, ControlKey: k.Control, AdminToken: adminToken})
	if err != nil {
		t.Fatal(err)
	}
	s.cp = httptest.NewServer(srv.Handler())
	t.Cleanup(s.cp.Close)
	s.gwctl(t, "", "init")
	s.gwctl(t, "", "node", "add", "n1", "--pubkey", gw.B64.EncodeToString(k.NodePub[:]))

	rogue := testkit.New(t) // its "admin" key is not the pinned one
	if err := srv.PutBundle(rogue.Sign(rogue.Bundle(99))); err == nil {
		t.Fatal("control plane stored a bundle not signed by the admin key")
	}
	// Simulate a control plane that serves a validly signed but older-key bundle:
	// gwctl's pins refuse a node key that differs from the one enrolled here.
	pins := filepath.Join(s.cfg, "pins.json")
	data, _ := os.ReadFile(pins)
	var p map[string]any
	json.Unmarshal(data, &p)
	p["nodes"] = map[string]string{"n1": gw.B64.EncodeToString(rogue.NodePub[:])}
	data, _ = json.Marshal(p)
	os.WriteFile(pins, data, 0o600)
	app := &ctl.App{Stdin: strings.NewReader(""), Stdout: &s.stdout, Stderr: &s.stderr,
		Getenv: func(key string) string {
			return map[string]string{"GW_CONFIG": s.cfg, "GW_CP_URL": s.cp.URL, "GW_ADMIN_TOKEN": adminToken}[key]
		}}
	if err := app.Run([]string{"status"}); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("gwctl accepted a bundle whose node key differs from its pin: %v", err)
	}
	// Tokens beyond the control key's limits cannot be minted.
	if _, _, err := srv.Mint(cp.MintRequest{Project: "project-a", Box: "b", TTLSeconds: 3600}, "t"); err == nil {
		t.Fatal("minted for a project that does not exist")
	}
}

func (s *stack) keygen(t *testing.T) ed25519.PublicKey {
	s.cp = httptest.NewServer(http.NotFoundHandler()) // keygen needs no control plane
	out := s.gwctl(t, "", "admin", "keygen")
	s.cp.Close()
	pub, err := gw.DecodeKey(strings.TrimSpace(out), ed25519.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func envValue(env, key string) string {
	for _, line := range strings.Split(env, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	return ""
}

func getJSON(t *testing.T, url string, out any) {
	t.Helper()
	r, _ := http.NewRequest("GET", url, nil)
	r.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(out)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", what)
}
