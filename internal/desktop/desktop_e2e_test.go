package desktop_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/bundle"
	"github.com/thelaggingway/bouncer/internal/cp"
	"github.com/thelaggingway/bouncer/internal/desktop"
	"github.com/thelaggingway/bouncer/internal/gw"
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

func TestDesktopLocalEndToEnd(t *testing.T) {
	k, _, profiles, opts := setup(t)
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
	if err := l.Edit(func(b *gw.Bundle) error {
		if _, err := bundle.SetSecret(b, "GH_TOKEN", testkit.GHToken, bundle.Policy{Hosts: []string{"api.github.com"}}, false, time.Now()); err != nil {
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
	if strings.Contains(raw, testkit.GHToken) {
		t.Fatal("response was not scrubbed")
	}
	seen, _ := k.Last()
	if seen == nil || seen.Header.Get("Authorization") != "Bearer "+testkit.GHToken {
		t.Fatalf("upstream did not receive substituted value: %#v", seen)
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
	resp, err = c.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("request after revoke unexpectedly succeeded with %s", resp.Status)
	}
	if !strings.Contains(err.Error(), "Proxy Authentication Required") && !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("request after revoke failed for unexpected reason: %v", err)
	}
}

func TestDesktopRemoteClientAndUIOriginGate(t *testing.T) {
	k, keys, profiles, opts := setup(t)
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
	r, err := desktop.StartRemote(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	client := &http.Client{CheckRedirect: func(req *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp := do(t, client, http.MethodGet, r.URL(), nil, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("entry URL status=%d", resp.StatusCode)
	}
	entry, _ := http.NewRequest(http.MethodGet, r.URL(), nil)
	cookie := resp.Cookies()[0]
	resp.Body.Close()
	noCookie := do(t, http.DefaultClient, http.MethodGet, entry.URL.Scheme+"://"+entry.URL.Host+"/", nil, nil)
	if noCookie.StatusCode != http.StatusForbidden {
		t.Fatalf("missing cookie status=%d", noCookie.StatusCode)
	}
	noCookie.Body.Close()
	form := url.Values{"action": {"save"}}
	request, _ := http.NewRequest(http.MethodPost, entry.URL.Scheme+"://"+entry.URL.Host+"/admin/secrets", strings.NewReader(form.Encode()))
	request.AddCookie(cookie)
	request.Header.Set("Origin", "https://attacker.invalid")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cross, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if cross.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST status=%d", cross.StatusCode)
	}
	cross.Body.Close()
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
	ts := httptest.NewServer(remote.Handler())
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
	if err := z.Edit(context.Background(), func(b *gw.Bundle) error {
		b.Nodes = append(b.Nodes, gw.Node{ID: testkit.NodeID, PublicKey: k.NodePub[:]})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := z.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := z.Edit(context.Background(), func(b *gw.Bundle) error {
		b.ControlKeys = []gw.ControlKey{{PublicKey: controlPub, Projects: []string{"*"}, MaxTTL: int64(time.Hour.Seconds())}}
		if _, err := bundle.SetSecret(b, "GH_TOKEN", testkit.GHToken, bundle.Policy{Hosts: []string{"api.github.com"}}, false, time.Now()); err != nil {
			return err
		}
		if err := bundle.AddProject(b, "project-a", ""); err != nil {
			return err
		}
		return bundle.Grant(b, "project-a", true, "GH_TOKEN")
	}); err != nil {
		t.Fatal(err)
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
	minted, err := z.Mint(context.Background(), "project-a", "test-box", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Extend(context.Background(), minted.Record.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := z.Revoke(context.Background(), cp.RevokeRequest{Kind: "token", Value: minted.Record.ID}, true); err != nil {
		t.Fatal(err)
	}
}
