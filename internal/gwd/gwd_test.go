package gwd_test

import (
	"bufio"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/gwd"
	"github.com/thelaggingway/bouncer/internal/testkit"
)

type world struct {
	*testkit.Kit
	node  *gwd.Node
	proxy *httptest.Server // HTTPS proxy scheme, as boxes use it
	token string
	c     gw.Claims
}

func newWorld(t *testing.T) *world {
	k := testkit.New(t)
	w := &world{Kit: k}
	w.node = newNode(t, k, filepath.Join(t.TempDir(), "cache.enc"))
	if err := w.node.ApplyBundle(k.Sign(k.Bundle(1))); err != nil {
		t.Fatal(err)
	}
	w.proxy = httptest.NewTLSServer(w.node.Handler())
	t.Cleanup(w.proxy.Close)
	w.token, w.c = k.Token(testkit.ProjectMain, "box-a", time.Hour)
	return w
}

func newNode(t *testing.T, k *testkit.Kit, cache string) *gwd.Node {
	return gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: k.NodePub, NodePriv: k.NodePriv,
		AdminKey: k.Admin.Public().(ed25519.PublicKey), CA: k.GatewayCA, CachePath: cache,
		UpstreamTLS: k.UpstreamTLS(), Dial: k.Dial})
}

func (w *world) client(project, token string) *http.Client {
	return w.Client(w.proxy.URL, project, token, w.proxy.Certificate())
}

func TestMITMSwapAndScrub(t *testing.T) {
	w := newWorld(t)
	cl := w.client(testkit.ProjectMain, w.token)
	req, _ := http.NewRequest("POST", "https://api.github.com/user?per_page=1&sig=gw_ph_GH_TOKEN",
		strings.NewReader(`{"token":"gw_ph_GH_TOKEN"}`))
	req.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("box↔gateway spoke %s; want HTTP/2 over the hijacked CONNECT", resp.Proto)
	}
	if resp.TLS.PeerCertificates[0].Issuer.CommonName != "test gateway CA" {
		t.Fatalf("not intercepted: cert from %s", resp.TLS.PeerCertificates[0].Issuer.CommonName)
	}
	echo, raw := testkit.ReadEcho(t, resp)
	seen, _ := w.Last()
	// Upstream got the real value everywhere...
	if seen.Header.Get("Authorization") != "Bearer "+testkit.GHToken || !strings.Contains(seen.Body, testkit.GHToken) ||
		!strings.Contains(seen.RawQuery, testkit.GHToken) {
		t.Fatalf("upstream did not receive the real value: %+v", seen)
	}
	if seen.Header.Get("Proxy-Authorization") != "" || seen.Header.Get("X-Forwarded-For") != "" {
		t.Error("proxy credentials or forwarding headers leaked upstream")
	}
	// ...and the box got only placeholders back, in headers and body.
	testkit.NoValues(t, "response body", raw)
	if resp.Header.Get("X-Echo-Auth") != "Bearer gw_ph_GH_TOKEN" || echo.Header.Get("Authorization") != "Bearer gw_ph_GH_TOKEN" {
		t.Errorf("response not scrubbed: %q", resp.Header.Get("X-Echo-Auth"))
	}
	ev := w.node.Events()
	if len(ev) == 0 || ev[len(ev)-1].Kind != "swap" || ev[len(ev)-1].Path != "/user" || ev[len(ev)-1].Box != "box-a" {
		t.Fatalf("audit = %+v", ev)
	}
	evJSON, _ := json.Marshal(ev)
	testkit.NoValues(t, "audit events", string(evJSON))
	if strings.Contains(string(evJSON), "per_page") || strings.Contains(string(evJSON), w.token) {
		t.Error("audit holds a query string or the box token")
	}
}

func TestBlindPassthrough(t *testing.T) {
	w := newWorld(t)
	cl := w.client(testkit.ProjectMain, w.token)
	req, _ := http.NewRequest("GET", "https://plain.example.com/files?x=1", nil)
	req.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// The box talked TLS straight to the upstream: the gateway never decrypted it.
	if iss := resp.TLS.PeerCertificates[0].Issuer.CommonName; iss != "test upstream CA" {
		t.Fatalf("non-secret host was intercepted (issuer %s)", iss)
	}
	seen, _ := w.Last()
	if seen.Header.Get("Authorization") != "Bearer gw_ph_GH_TOKEN" {
		t.Fatal("tunnel altered the request")
	}
	// The tunnel event is logged after the client hangs up.
	cl.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range w.node.Events() {
			if e.Kind == "tunnel" && e.Host == "plain.example.com" && e.Bytes > 0 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no tunnel audit event")
}

func TestProxyAuth(t *testing.T) {
	w := newWorld(t)
	expired, _ := w.Token(testkit.ProjectMain, "box-a", -time.Minute)
	for name, cl := range map[string]*http.Client{
		"wrong project": w.client(testkit.ProjectOther, w.token),
		"bad token":     w.client(testkit.ProjectMain, "gwt1.bogus.bogus"),
		"expired token": w.client(testkit.ProjectMain, expired),
		"no token":      w.Client(w.proxy.URL, "", "", w.proxy.Certificate()),
	} {
		_, err := cl.Get("https://api.github.com/")
		if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Errorf("%s: err = %v, want 407", name, err)
		}
	}
	if _, n := w.Last(); n != 0 {
		t.Fatalf("upstream reached %d times without valid auth", n)
	}
	// Plain-http absolute-form requests are refused: a secret must never travel in cleartext.
	resp, err := w.client(testkit.ProjectMain, w.token).Get("http://api.github.com/")
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("plain http through proxy: %v %v", resp, err)
	}
}

func TestGitBasicThroughProxy(t *testing.T) {
	w := newWorld(t)
	req, _ := http.NewRequest("GET", "https://github.com/o/r.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("x-access-token", "gw_ph_GH_TOKEN")
	resp, err := w.client(testkit.ProjectMain, w.token).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, raw := testkit.ReadEcho(t, resp)
	seen, _ := w.Last()
	r := &http.Request{Header: seen.Header}
	if u, p, ok := r.BasicAuth(); !ok || u != "x-access-token" || p != testkit.GHToken {
		t.Fatal("git basic auth not swapped upstream")
	}
	testkit.NoValues(t, "git response", raw)
}

func TestReverseMode(t *testing.T) {
	w := newWorld(t)
	rev := httptest.NewServer(w.node.Handler()) // Caddy terminates TLS in front of this in production
	t.Cleanup(rev.Close)
	req, _ := http.NewRequest("GET", rev.URL+"/t/"+w.token+"/p/GH_TOKEN/repos/o/r?ref=main", nil)
	req.Header.Set("Authorization", "token gw_ph_GH_TOKEN")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	echo, raw := testkit.ReadEcho(t, resp)
	seen, _ := w.Last()
	if resp.StatusCode != 200 || echo.Host != "api.github.com" || seen.Path != "/repos/o/r" || seen.RawQuery != "ref=main" ||
		seen.Header.Get("Authorization") != "token "+testkit.GHToken {
		t.Fatalf("reverse mode: status %d, upstream saw %+v", resp.StatusCode, seen)
	}
	testkit.NoValues(t, "reverse response", raw)
	for path, want := range map[string]int{
		"/t/" + w.token + "/p/NOTES_API_TOKEN/v1/users": 403, // not granted to this project
		"/t/" + w.token + "/p/CANARY_GH/x":              403,
		"/t/gwt1.bad.bad/p/GH_TOKEN/x":                  401,
		"/t/" + w.token + "/GH_TOKEN/x":                 401,
	} {
		resp, err := http.Get(rev.URL + path)
		if err != nil || resp.StatusCode != want {
			t.Errorf("%s: %v %v, want %d", path, resp.Status, err, want)
		}
		resp.Body.Close()
	}
}

func TestSSEStreamsAndScrubs(t *testing.T) {
	w := newWorld(t)
	resp, err := w.client(testkit.ProjectMain, w.token).Get("https://api.github.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	start := time.Now()
	br := bufio.NewReader(resp.Body)
	first, _ := br.ReadString('\n')
	if first != "data: first\n" || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("first event %q arrived after %s; the stream is being buffered", first, time.Since(start))
	}
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: gw_ph_GH_TOKEN") {
		t.Fatalf("value split across flushes was not scrubbed: %q", rest)
	}
}

func TestInstantRevocationCutsOpenConnections(t *testing.T) {
	w := newWorld(t)
	cl := w.client(testkit.ProjectMain, w.token)
	get := func() error {
		resp, err := cl.Get("https://api.github.com/ping")
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				return &statusErr{resp.StatusCode}
			}
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	_, before := w.Last()
	rev, _ := gw.SignRevocations(w.Control, &gw.Revocations{Seq: 1, Boxes: []string{"project-a/box-a"}})
	if err := w.node.ApplyRevocations(rev); err != nil {
		t.Fatal(err)
	}
	// The keep-alive connection from the first request must not carry another one.
	if err := get(); err == nil {
		t.Fatal("request succeeded after the box was revoked")
	}
	if _, after := w.Last(); after != before {
		t.Fatal("upstream reached after revocation")
	}
	// A revocation signed by a key the bundle does not trust is ignored.
	rogue := testkit.New(t)
	bad, _ := gw.SignRevocations(rogue.Control, &gw.Revocations{Seq: 9})
	if err := w.node.ApplyRevocations(bad); err == nil {
		t.Fatal("revocation from an unknown key accepted")
	}
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return http.StatusText(e.code) }

func TestBundleRollbackAndCache(t *testing.T) {
	w := newWorld(t)
	if err := w.node.ApplyBundle(w.Sign(w.Bundle(3))); err != nil {
		t.Fatal(err)
	}
	if err := w.node.ApplyBundle(w.Sign(w.Bundle(2))); err == nil {
		t.Fatal("older bundle accepted")
	}
	rogue := testkit.New(t)
	if err := w.node.ApplyBundle(rogue.Sign(w.Bundle(9))); err == nil {
		t.Fatal("bundle signed by another admin key accepted")
	}
	rev, _ := gw.SignRevocations(w.Control, &gw.Revocations{Seq: 4, Projects: []string{"project-b"}})
	if err := w.node.ApplyRevocations(rev); err != nil {
		t.Fatal(err)
	}

	// A fresh node (control plane down) restores both from the encrypted cache.
	cache := filepath.Join(t.TempDir(), "cache.enc")
	n1 := newNode(t, w.Kit, cache)
	n1.ApplyBundle(w.Sign(w.Bundle(3)))
	n1.ApplyRevocations(rev)
	data, _ := os.ReadFile(cache)
	if strings.Contains(string(data), "api.github.com") || strings.Contains(string(data), "GH_TOKEN") {
		t.Fatal("cache is not encrypted")
	}
	n2 := newNode(t, w.Kit, cache)
	if err := n2.LoadCache(); err != nil {
		t.Fatal(err)
	}
	if st := n2.State(); st.Bundle.Version != 3 || st.Rev.Seq != 4 || len(st.Secrets) != 5 {
		t.Fatalf("restored v%d rev %d secrets %d", st.Bundle.Version, st.Rev.Seq, len(st.Secrets))
	}
	// Another node key cannot read it.
	other := testkit.New(t)
	n3 := gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: other.NodePub, NodePriv: other.NodePriv,
		AdminKey: w.Admin.Public().(ed25519.PublicKey), CA: w.GatewayCA, CachePath: cache})
	if err := n3.LoadCache(); err == nil {
		t.Fatal("cache opened with another node's key")
	}
}

func TestMetricsAndHealth(t *testing.T) {
	w := newWorld(t)
	if resp, err := w.client(testkit.ProjectMain, w.token).Get("https://api.github.com/x"); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	// The event is recorded after the handler returns, just after the client has the body.
	var body string
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		rec := httptest.NewRecorder()
		w.node.Metrics.ServeHTTP(rec, nil)
		if body = rec.Body.String(); strings.Contains(body, `gw_requests_total{mode="proxy"`) {
			break
		}
	}
	for _, want := range []string{`gw_bundle_version 1`, `gw_requests_total{mode="proxy",kind="pass"} 1`,
		`gw_request_duration_seconds_count{mode="proxy"} 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
	resp, _ := w.proxy.Client().Get(w.proxy.URL + "/healthz")
	if resp == nil || resp.StatusCode != 200 {
		t.Error("healthz not ok")
	}
}

func TestPrivateDestinationsRefused(t *testing.T) {
	k := testkit.New(t)
	n := gwd.New(gwd.Config{NodeID: testkit.NodeID, NodePub: k.NodePub, NodePriv: k.NodePriv,
		AdminKey: k.Admin.Public().(ed25519.PublicKey), CA: k.GatewayCA})
	if err := n.ApplyBundle(k.Sign(k.Bundle(1))); err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(n.Handler())
	defer px.Close()
	metrics := httptest.NewServer(n.Metrics) // stands in for the node's own loopback services
	defer metrics.Close()
	tok, _ := k.Token(testkit.ProjectMain, "b", time.Hour)
	cl := k.Client(px.URL, testkit.ProjectMain, tok, nil)
	cl.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	_, err := cl.Get("https://" + strings.TrimPrefix(metrics.URL, "http://") + "/")
	if err == nil || !strings.Contains(err.Error(), "Bad Gateway") {
		t.Fatalf("CONNECT to loopback: %v, want 502", err)
	}
}

// TestBasicEchoCannotLeak: a git-style Basic credential sent to an endpoint
// that echoes it back (as httpbin.org/headers does) reaches the upstream as
// the real value but returns to the box as the placeholder, in both proxy and
// reverse mode.
func TestBasicEchoCannotLeak(t *testing.T) {
	w := newWorld(t)
	rev := httptest.NewServer(w.node.Handler())
	t.Cleanup(rev.Close)
	for mode, do := range map[string]func(*http.Request) (*http.Response, error){
		"proxy": func(r *http.Request) (*http.Response, error) {
			return w.client(testkit.ProjectMain, w.token).Do(r)
		},
		"reverse": func(r *http.Request) (*http.Response, error) {
			u := rev.URL + "/t/" + w.token + "/p/GH_TOKEN" + r.URL.Path
			r2, _ := http.NewRequest("GET", u, nil)
			r2.Header = r.Header
			return http.DefaultClient.Do(r2)
		},
	} {
		req, _ := http.NewRequest("GET", "https://api.github.com/headers", nil)
		req.SetBasicAuth("x-access-token", "gw_ph_GH_TOKEN")
		resp, err := do(req)
		if err != nil {
			t.Fatal(mode, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		seen, _ := w.Last()
		if u, p, _ := (&http.Request{Header: seen.Header}).BasicAuth(); u != "x-access-token" || p != testkit.GHToken {
			t.Fatalf("%s: upstream did not receive the real credential", mode)
		}
		var echo struct{ Headers map[string]string }
		if err := json.Unmarshal(raw, &echo); err != nil {
			t.Fatalf("%s: %q", mode, raw)
		}
		got := (&http.Request{Header: http.Header{"Authorization": {echo.Headers["Authorization"]}}})
		u, p, ok := got.BasicAuth()
		if !ok || u != "x-access-token" || p != "gw_ph_GH_TOKEN" {
			t.Errorf("%s: echoed Basic header decodes to %q:%q, want the placeholder", mode, u, p)
		}
		testkit.NoValues(t, mode+" echo", string(raw))
	}
}

func TestBootstrapCAAndMITMInit(t *testing.T) {
	w := newWorld(t)
	// Publish a v2 bundle with public ProxyURL + ReverseURL on the node.
	b := w.Bundle(2)
	b.Nodes[0].ProxyURL = "https://proxy.example.test:8443"
	b.Nodes[0].ReverseURL = "https://bouncer.example.test"
	if err := w.node.ApplyBundle(w.Sign(b)); err != nil {
		t.Fatal(err)
	}
	rev := httptest.NewServer(w.node.Handler())
	t.Cleanup(rev.Close)

	// Unauthenticated /ca.pem is refused.
	resp, err := http.Get(rev.URL + "/t/badtoken/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token /ca.pem status = %d, want 401", resp.StatusCode)
	}

	// Authenticated /ca.pem returns a valid PEM cert.
	resp, err = http.Get(rev.URL + "/t/" + w.token + "/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	caBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(caBytes), "BEGIN CERTIFICATE") {
		t.Fatalf("/ca.pem status = %d, body = %q", resp.StatusCode, string(caBytes))
	}

	// /init downloads ca.pem and exports HTTPS_PROXY, NO_PROXY, and CA vars.
	resp, err = http.Get(rev.URL + "/t/" + w.token + "/init")
	if err != nil {
		t.Fatal(err)
	}
	initScript, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s := string(initScript)
	for _, want := range []string{
		"/ca.pem",
		"export HTTPS_PROXY=\"https://" + testkit.ProjectMain + ":" + w.token + "@proxy.example.test:8443\"",
		"export NO_PROXY=",
		"bouncer.example.test",
		"export SSL_CERT_FILE=\"$HOME/.bouncer-ca-bundle.pem\"",
		"export NODE_EXTRA_CA_CERTS=\"$HOME/.bouncer-ca.pem\"",
		"export NODE_USE_ENV_PROXY=1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("/init missing %q:\n%s", want, s)
		}
	}
}
