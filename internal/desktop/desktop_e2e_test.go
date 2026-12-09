package desktop_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/bundle"
	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/desktop"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/gwd"
	"github.com/thelaggingway/bouncer/internal/keystore"
	"github.com/thelaggingway/bouncer/internal/testkit"
)

func setup(t *testing.T) (*testkit.Kit, *keystore.Memory, *desktop.Profiles, desktop.Options) {
	t.Helper()
	k := testkit.New(t)
	keys := keystore.NewMemory()
	profiles, err := desktop.OpenProfiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return k, keys, profiles, desktop.Options{Keys: keys, Profiles: profiles, PollInterval: 20 * time.Millisecond,
		Local: desktop.LocalOptions{ProxyAddr: "127.0.0.1:0", ReverseAddr: "127.0.0.1:0", AllowPrivate: true, UpstreamTLS: k.UpstreamTLS(), Dial: k.Dial}}
}

func do(t *testing.T, client *http.Client, method, target string, body io.Reader, headers http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, values := range headers {
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func awaitAlarm(t *testing.T, alarms <-chan desktop.Alarm, timeout time.Duration) desktop.Alarm {
	t.Helper()
	select {
	case a := <-alarms:
		return a
	case <-time.After(timeout):
		t.Fatal("timed out waiting for stray alarm")
		return desktop.Alarm{}
	}
}

func awaitInitialPoll(t *testing.T, status func() desktop.Status) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for status().CheckedAt.IsZero() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if status().CheckedAt.IsZero() {
		t.Fatal("poller did not complete its initial baseline poll")
	}
}

func postAdminForm(t *testing.T, client *http.Client, target, origin string, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func parseCert(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("expected a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestDesktopLocalEndToEnd(t *testing.T) {
	k, _, profiles, opts := setup(t)
	alarms := make(chan desktop.Alarm, 4)
	opts.Notify = func(a desktop.Alarm) { alarms <- a }
	p := desktop.Profile{ID: "local", Name: "Local", Mode: desktop.ModeLocal}
	if err := profiles.Save(p); err != nil {
		t.Fatal(err)
	}
	l, err := desktop.StartLocal(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	})
	awaitInitialPoll(t, l.Status)
	if err := l.Edit(func(b *gw.Bundle) error {
		if _, err := bundle.SetSecret(b, "GH_TOKEN", testkit.GHToken, bundle.Policy{Hosts: []string{"api.github.com"}}, false, time.Now()); err != nil {
			return err
		}
		if _, err := bundle.SetSecret(b, "NOTES_API_TOKEN", testkit.NotesToken, bundle.Policy{Hosts: []string{"api.notes.test"}}, false, time.Now()); err != nil {
			return err
		}
		if err := bundle.AddProject(b, "project-a", ""); err != nil {
			return err
		}
		return bundle.Grant(b, "project-a", true, "GH_TOKEN")
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for (l.Node().State() == nil || l.Node().State().Secrets["GH_TOKEN"] == nil) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if l.Node().State() == nil || l.Node().State().Secrets["GH_TOKEN"] == nil {
		t.Fatal("local node did not receive the edited secret")
	}
	m, err := l.Mint(context.Background(), "project-a", "desktop", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/t/" + m.Token + "/ca.pem", "/t/" + m.Token + "/init"} {
		resp := do(t, http.DefaultClient, http.MethodGet, l.ReverseURL()+path, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %s", path, resp.Status)
		}
		resp.Body.Close()
	}
	caResp := do(t, http.DefaultClient, http.MethodGet, l.ReverseURL()+"/t/"+m.Token+"/ca.pem", nil, nil)
	caPEM, err := io.ReadAll(caResp.Body)
	caResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("reverse CA endpoint returned no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	c := k.Client(l.ProxyURL(), "project-a", m.Token, cert)
	resp := do(t, c, http.MethodGet, "https://api.github.com/headers", nil, http.Header{"Authorization": {"Bearer gw_ph_GH_TOKEN"}})
	_, raw := testkit.ReadEcho(t, resp)
	testkit.NoValues(t, "proxied response", raw)
	seen, _ := k.Last()
	if seen == nil || seen.Header.Get("Authorization") != "Bearer "+testkit.GHToken {
		t.Fatalf("upstream did not receive substituted value: %#v", seen)
	}
	resp = do(t, c, http.MethodGet, "https://api.notes.test/stray", nil, http.Header{"Authorization": {"Bearer gw_ph_NOTES_API_TOKEN"}})
	resp.Body.Close()
	alarm := awaitAlarm(t, alarms, 10*time.Second)
	if len(alarm.Event.Stray) == 0 || alarm.Title() != "Bouncer alarm: stray" {
		t.Fatalf("unexpected local stray alarm: %#v (%q)", alarm.Event, alarm.Title())
	}
	resp = do(t, c, http.MethodGet, "https://plain.example.com/plain", nil, nil)
	resp.Body.Close()
	if seen, _ = k.Last(); seen == nil || seen.Host != "plain.example.com" {
		t.Fatalf("plain host was not tunneled: %#v", seen)
	}
	if _, err := l.Extend(context.Background(), m.Record.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := l.Revoke(context.Background(), cp.RevokeRequest{Kind: "token", Value: m.Record.ID}, true); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for l.Node().State().Rev.Tokens[m.Record.ID] == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/headers", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	_, hitsBefore := k.Last()
	resp, err = c.Do(req)
	if _, hits := k.Last(); hits != hitsBefore {
		t.Fatal("request after revoke reached the upstream")
	}
	if err == nil {
		// A pooled MITM tunnel can outlive the revocation by a moment; the
		// gateway then refuses the request inside it (the upstream only says 200).
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("request after revoke unexpectedly succeeded with %s", resp.Status)
		}
	}
	// Otherwise the CONNECT was refused (407) or the sweep cut the pooled
	// tunnel (reset or EOF); either way the upstream saw nothing.
}

func TestDesktopRemoteClientAndUIOriginGate(t *testing.T) {
	k, keys, profiles, opts := setup(t)
	alarms := make(chan desktop.Alarm, 4)
	opts.Notify = func(a desktop.Alarm) { alarms <- a }
	adminPub, adminKey, _ := ed25519.GenerateKey(rand.Reader)
	_, controlKey, _ := ed25519.GenerateKey(rand.Reader)
	// Populate the standalone admin-enabled server with a valid signed bundle.
	dir := t.TempDir()
	srv, err := cp.Open(cp.Config{DataDir: dir, AdminKey: adminPub, AdminSigningKey: adminKey, ControlKey: controlKey, AdminToken: "fake-admin-token"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	if err := srv.Edit(func(b *gw.Bundle) error {
		*b = *k.Bundle(1)
		b.ControlKeys[0].PublicKey = controlKey.Public().(ed25519.PublicKey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p := desktop.Profile{ID: "remote", Name: "Remote", Mode: desktop.ModeRemote, ServerURL: ts.URL}
	if err := desktop.SetAdminToken(keys, p.ID, "fake-admin-token"); err != nil {
		t.Fatal(err)
	}
	if err := profiles.Save(p); err != nil {
		t.Fatal(err)
	}
	opts.PollInterval = 5 * time.Second
	r, err := desktop.StartRemote(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	resp := do(t, client, http.MethodGet, r.URL(), nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("entry URL status=%d", resp.StatusCode)
	}
	entryURL, _ := url.Parse(r.URL())
	uiOrigin := entryURL.Scheme + "://" + entryURL.Host
	noCookie := do(t, http.DefaultClient, http.MethodGet, uiOrigin+"/", nil, nil)
	if noCookie.StatusCode != http.StatusForbidden {
		t.Fatalf("missing cookie status=%d", noCookie.StatusCode)
	}
	noCookie.Body.Close()
	cross, err := client.Do(func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, uiOrigin+"/admin/secrets", strings.NewReader(""))
		req.Header.Set("Origin", "https://attacker.invalid")
		return req
	}())
	if err != nil {
		t.Fatal(err)
	}
	if cross.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST status=%d", cross.StatusCode)
	}
	cross.Body.Close()
	before, _ := srv.Status()
	secretForm := url.Values{"mode": {"new"}, "name": {"DESKTOP_TEST_KEY"}, "value": {"desktop-FAKE-secret-0123456789"}, "hosts": {"api.notes.test"}, "folder": {"project-a"}}
	resp = postAdminForm(t, client, uiOrigin+"/admin/secret", uiOrigin, secretForm)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new-secret form status=%d", resp.StatusCode)
	}
	rotated := url.Values{"mode": {"rotate"}, "name": {"DESKTOP_TEST_KEY"}, "value": {"desktop-FAKE-rotated-987654321"}}
	resp = postAdminForm(t, client, uiOrigin+"/admin/secret", uiOrigin, rotated)
	resp.Body.Close()
	policy := url.Values{"name": {"DESKTOP_TEST_KEY"}, "hosts": {"x.training.test"}, "prefix": {""}, "base_url": {""}}
	resp = postAdminForm(t, client, uiOrigin+"/admin/secret-policy", uiOrigin, policy)
	resp.Body.Close()
	after, _ := srv.Status()
	if after != before+3 {
		t.Fatalf("remote bundle version advanced %d → %d, want three form edits", before, after)
	}
	var signed gw.Signed
	resp = do(t, &http.Client{Timeout: time.Second}, http.MethodGet, ts.URL+"/v1/admin/bundle", nil, http.Header{"Authorization": {"Bearer fake-admin-token"}})
	if err := json.NewDecoder(resp.Body).Decode(&signed); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	bundleDoc, err := gw.OpenBundle(&signed, adminPub)
	if err != nil {
		t.Fatal(err)
	}
	if got := bundleDoc.Secret("DESKTOP_TEST_KEY"); got == nil || len(got.Hosts) != 1 || got.Hosts[0] != "x.training.test" || got.Version != 2 {
		t.Fatalf("secret rotation/policy mismatch: %#v", got)
	}
	minted, err := r.Mint(context.Background(), "project-a", "test-box", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Extend(context.Background(), minted.Record.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := r.Revoke(context.Background(), cp.RevokeRequest{Kind: "token", Value: minted.Record.ID}, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	opts.PollInterval = 20 * time.Millisecond
	alarmRemote, err := desktop.StartRemote(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { alarmRemote.Close() })
	awaitInitialPoll(t, alarmRemote.Status)
	strayMint, err := alarmRemote.Mint(context.Background(), "project-a", "stray-box", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var nodeEnrollment struct {
		Token string `json:"token"`
	}
	resp = do(t, http.DefaultClient, http.MethodPost, ts.URL+"/v1/admin/nodes", strings.NewReader(`{"id":"gw-test-1"}`), http.Header{"Authorization": {"Bearer fake-admin-token"}, "Content-Type": {"application/json"}})
	if err := json.NewDecoder(resp.Body).Decode(&nodeEnrollment); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	node := gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: k.NodePub, NodePriv: k.NodePriv, AdminKey: adminPub, CA: k.GatewayCA,
		ControlURL: ts.URL, NodeToken: nodeEnrollment.Token, CachePath: filepath.Join(t.TempDir(), "remote-node.cache"), PollInterval: 20 * time.Millisecond,
		AllowPrivate: true, UpstreamTLS: k.UpstreamTLS(), Dial: k.Dial})
	nodeCtx, stopNode := context.WithCancel(context.Background())
	nodeDone := make(chan struct{})
	go func() { defer close(nodeDone); node.Run(nodeCtx) }()
	nodeServer := httptest.NewServer(node.Handler())
	t.Cleanup(func() { nodeServer.Close(); stopNode(); <-nodeDone; node.Close() })
	deadline := time.Now().Add(2 * time.Second)
	for node.State() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if node.State() == nil {
		t.Fatal("remote gwd did not fetch its signed bundle")
	}
	strayClient := k.Client(nodeServer.URL, "project-a", strayMint.Token, nil)
	resp = do(t, strayClient, http.MethodGet, "https://api.notes.test/stray", nil, http.Header{"Authorization": {"Bearer gw_ph_NOTES_API_TOKEN"}})
	resp.Body.Close()
	alarm := awaitAlarm(t, alarms, 10*time.Second)
	if len(alarm.Event.Stray) == 0 || alarm.Title() != "Bouncer alarm: stray" {
		t.Fatalf("unexpected remote stray alarm: %#v (%q)", alarm.Event, alarm.Title())
	}
}

func TestDesktopZeroTrustCiphertextAndBundlePublish(t *testing.T) {
	k, keys, profiles, opts := setup(t)
	adminPub, adminKey, _ := ed25519.GenerateKey(rand.Reader)
	controlPub, controlKey, _ := ed25519.GenerateKey(rand.Reader)
	remoteDir := t.TempDir()
	remote, err := cp.Open(cp.Config{DataDir: remoteDir, AdminKey: adminPub, ControlKey: controlKey, AdminToken: "fake-zero-token"})
	if err != nil {
		t.Fatal(err)
	}
	var tamperBundle atomic.Bool
	remoteHandler := remote.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/admin/bundle" && tamperBundle.Load() {
			var signed gw.Signed
			if err := json.NewDecoder(r.Body).Decode(&signed); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var b gw.Bundle
			if err := json.Unmarshal(signed.Payload, &b); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if len(b.Nodes) == 0 {
				http.Error(w, "bundle has no nodes", http.StatusInternalServerError)
				return
			}
			changed := make([]byte, 32)
			changed[0] = 1
			b.Nodes[0].PublicKey = changed
			signed.Payload, _ = json.Marshal(b)
			json.NewEncoder(w).Encode(signed)
			return
		}
		remoteHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { ts.Close(); remote.Close() })
	unauthenticated := do(t, http.DefaultClient, http.MethodGet, ts.URL+"/admin/secrets", nil, nil)
	if unauthenticated.StatusCode != http.StatusNotFound {
		t.Fatalf("ciphertext-only /admin/secrets status=%d", unauthenticated.StatusCode)
	}
	unauthenticated.Body.Close()
	if err := remote.Edit(func(*gw.Bundle) error { return nil }); err == nil {
		t.Fatal("ciphertext-only gwcp unexpectedly permits local edits")
	}
	if err := desktop.ImportAdminKey(keys, "zero", adminKey.Seed()); err != nil {
		t.Fatal(err)
	}
	p := desktop.Profile{ID: "zero", Name: "Zero Trust", Mode: desktop.ModeZeroTrust, ServerURL: ts.URL, ControlPub: base64.StdEncoding.EncodeToString(controlPub)}
	if err := desktop.SetAdminToken(keys, p.ID, "fake-zero-token"); err != nil {
		t.Fatal(err)
	}
	if err := profiles.Save(p); err != nil {
		t.Fatal(err)
	}
	z, err := desktop.StartZeroTrust(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { z.Close() })
	caCert, caKey, err := ca.NewRoot("mode3 test CA", []string{"api.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	nodeCA, err := ca.Parse(caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	nodeToken, err := z.AddNode(context.Background(), gw.Node{ID: testkit.NodeID, PublicKey: k.NodePub[:]})
	if err != nil {
		t.Fatal(err)
	}
	node := gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: k.NodePub, NodePriv: k.NodePriv, AdminKey: adminPub, CA: nodeCA,
		ControlURL: ts.URL, NodeToken: nodeToken, CachePath: filepath.Join(t.TempDir(), "zero-node.cache"), PollInterval: 20 * time.Millisecond,
		AllowPrivate: true, UpstreamTLS: k.UpstreamTLS(), Dial: k.Dial})
	nodeCtx, stopNode := context.WithCancel(context.Background())
	nodeDone := make(chan struct{})
	go func() { defer close(nodeDone); node.Run(nodeCtx) }()
	nodeServer := httptest.NewServer(node.Handler())
	t.Cleanup(func() { nodeServer.Close(); stopNode(); <-nodeDone; node.Close() })
	if err := z.Edit(context.Background(), func(b *gw.Bundle) error {
		b.ControlKeys = []gw.ControlKey{{PublicKey: controlPub, Projects: []string{"*"}, MaxTTL: int64(time.Hour.Seconds())}}
		if _, err := bundle.SetSecret(b, "CUSTOM_TEST_KEY", "mode3-FAKE-key-0123456789", bundle.Policy{Hosts: []string{"x.training.test"}}, false, time.Now()); err != nil {
			return err
		}
		if err := bundle.AddProject(b, "project-a", ""); err != nil {
			return err
		}
		return bundle.Grant(b, "project-a", true, "CUSTOM_TEST_KEY")
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for (node.State() == nil || node.State().Secrets["CUSTOM_TEST_KEY"] == nil || node.State().Bundle.Version < 2) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if node.State() == nil || node.State().Secrets["CUSTOM_TEST_KEY"] == nil {
		t.Fatal("remote gwd did not long-poll the newly published secret")
	}
	root := parseCert(t, nodeCA.CertPEM())
	if !contains(root.PermittedDNSDomains, "x.training.test") {
		t.Fatalf("CA constraints did not expand: %v", root.PermittedDNSDomains)
	}
	minted, err := z.Mint(context.Background(), "project-a", "live-box", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client := k.Client(nodeServer.URL, "project-a", minted.Token, root)
	resp := do(t, client, http.MethodGet, "https://x.training.test/headers", nil, http.Header{"Authorization": {"Bearer gw_ph_CUSTOM_TEST_KEY"}})
	_, response := testkit.ReadEcho(t, resp)
	if strings.Contains(response, "mode3-FAKE-key-0123456789") {
		t.Fatal("remote MITM response leaked the secret")
	}
	seen, _ := k.Last()
	if seen == nil || seen.Header.Get("Authorization") != "Bearer mode3-FAKE-key-0123456789" {
		t.Fatalf("remote MITM did not swap placeholder: %#v", seen)
	}
	version, _ := remote.Status()
	if version < 2 {
		t.Fatalf("published bundle version=%d, want >=2", version)
	}
	err = filepath.Walk(remoteDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(testkit.GHToken)) {
			t.Errorf("remote file %s contains plaintext test secret", filepath.Base(path))
		}
		seed := adminKey.Seed()
		if bytes.Contains(data, seed) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(seed))) {
			t.Errorf("remote file %s contains admin signing seed", filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	pins, err := profiles.ReadPins(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	beforeTamper, _ := remote.Status()
	profilesDir, err := profiles.Dir(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	wrongPins := pins
	wrongPins.Nodes = map[string]string{testkit.NodeID: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	wrongPins.Version = pins.Version
	pinsData, err := json.Marshal(wrongPins)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilesDir, "pins.json"), pinsData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := z.Edit(context.Background(), func(*gw.Bundle) error { return nil }); err == nil {
		t.Fatal("edit succeeded with a mismatched saved node pin")
	}
	if _, err := z.AddNode(context.Background(), gw.Node{ID: "another-node", PublicKey: k.NodePub[:]}); err == nil {
		t.Fatal("AddNode succeeded with a mismatched saved node pin")
	}
	uiJar, _ := cookiejar.New(nil)
	uiClient := &http.Client{Jar: uiJar}
	uiResp := do(t, uiClient, http.MethodGet, z.URL(), nil, nil)
	uiResp.Body.Close()
	uiURL, _ := url.Parse(z.URL())
	uiWrite := url.Values{"name": {"CUSTOM_TEST_KEY"}, "hosts": {"different.example.test"}}
	uiResp = postAdminForm(t, uiClient, uiURL.Scheme+"://"+uiURL.Host+"/admin/secret-policy", uiURL.Scheme+"://"+uiURL.Host, uiWrite)
	if uiResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("UI edit with mismatched pin status=%d", uiResp.StatusCode)
	}
	uiResp.Body.Close()
	if current, _ := remote.Status(); current != beforeTamper {
		t.Fatalf("remote bundle version changed after pin refusal: %d → %d", beforeTamper, current)
	}
	if err := profiles.WritePins(p.ID, pins); err != nil {
		t.Fatal(err)
	}
	localBeforeTamper, _ := z.Server().Status()
	tamperBundle.Store(true)
	if err := z.Sync(context.Background()); err == nil {
		t.Fatal("Sync accepted a remote bundle with a swapped node key and invalid signature")
	}
	tamperBundle.Store(false)
	if localAfterTamper, _ := z.Server().Status(); localAfterTamper != localBeforeTamper {
		t.Fatalf("local bundle version changed after invalid-signature response: %d → %d", localBeforeTamper, localAfterTamper)
	}
	if current, _ := remote.Status(); current != beforeTamper {
		t.Fatalf("remote bundle changed after invalid-signature response: %d → %d", beforeTamper, current)
	}
	minted2, err := z.Mint(context.Background(), "project-a", "test-box", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Extend(context.Background(), minted2.Record.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := z.Revoke(context.Background(), cp.RevokeRequest{Kind: "token", Value: minted2.Record.ID}, true); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopManagerSwitchesReleaseFixedPorts(t *testing.T) {
	_, keys, profiles, opts := setup(t)
	adminPub, adminKey, _ := ed25519.GenerateKey(rand.Reader)
	_, controlKey, _ := ed25519.GenerateKey(rand.Reader)
	remote, err := cp.Open(cp.Config{DataDir: t.TempDir(), AdminKey: adminPub, AdminSigningKey: adminKey, ControlKey: controlKey, AdminToken: "fake-switch-token"})
	if err != nil {
		t.Fatal(err)
	}
	remoteServer := httptest.NewServer(remote.Handler())
	t.Cleanup(func() { remoteServer.Close(); remote.Close() })
	local := desktop.Profile{ID: "switch-local", Name: "Local", Mode: desktop.ModeLocal}
	rp := desktop.Profile{ID: "switch-remote", Name: "Remote", Mode: desktop.ModeRemote, ServerURL: remoteServer.URL}
	zp := desktop.Profile{ID: "switch-zero", Name: "Zero Trust", Mode: desktop.ModeZeroTrust, ServerURL: remoteServer.URL}
	for _, p := range []desktop.Profile{local, rp, zp} {
		if err := profiles.Save(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := desktop.SetAdminToken(keys, rp.ID, "fake-switch-token"); err != nil {
		t.Fatal(err)
	}
	if err := desktop.SetAdminToken(keys, zp.ID, "fake-switch-token"); err != nil {
		t.Fatal(err)
	}
	if err := desktop.ImportAdminKey(keys, zp.ID, adminKey.Seed()); err != nil {
		t.Fatal(err)
	}
	opts.Local.ProxyAddr = freeTCPAddr(t)
	for opts.Local.ReverseAddr == "" || opts.Local.ReverseAddr == opts.Local.ProxyAddr {
		opts.Local.ReverseAddr = freeTCPAddr(t)
	}
	manager := desktop.NewManager(opts)
	baseline := runtime.NumGoroutine()
	for pass := 0; pass < 2; pass++ {
		if _, err := manager.Switch(local.ID); err != nil {
			t.Fatalf("pass %d Local start: %v", pass, err)
		}
		if _, err := manager.Switch(rp.ID); err != nil {
			t.Fatalf("pass %d Remote start: %v", pass, err)
		}
		for _, addr := range []string{opts.Local.ProxyAddr, opts.Local.ReverseAddr} {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatalf("Local listener %s leaked after switch: %v", addr, err)
			}
			ln.Close()
		}
		if _, err := manager.Switch(zp.ID); err != nil {
			t.Fatalf("pass %d Zero-Trust start: %v", pass, err)
		}
		if _, err := manager.Switch(local.ID); err != nil {
			t.Fatalf("pass %d Local restart on fixed ports: %v", pass, err)
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline+3 && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline+3 {
		t.Fatalf("goroutines after Manager.Close=%d, baseline=%d", got, baseline)
	}
	for _, addr := range []string{opts.Local.ProxyAddr, opts.Local.ReverseAddr} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("Local listener %s leaked after Manager.Close: %v", addr, err)
		}
		ln.Close()
	}
}
