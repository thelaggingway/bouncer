// Package testkit builds a complete, self-contained gateway world for tests:
// admin/control/node keys, both CAs, a signed bundle with fake secrets, and
// a TLS upstream that answers for every test host and records what it got.
// Every value here is fake.
package testkit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/gw"
)

// Fake secret values. They look like the real formats so prefix logic is exercised.
const (
	GHToken      = "ghp_FAKE-fake012345-not-a-real-token"
	BillingKey   = "billing-FAKE-key-0123456789abcdef"
	TrainingKey  = "trn-FAKEtraining0123456789abcdefgh"
	NotesToken   = "nts_FAKEnotes0123456789abcdefgh"
	CanaryValue  = "ghp_CANARY-canary0123-not-a-real-token"
	NodeID       = "gw-test-1"
	ProjectMain  = "project-a"
	ProjectOther = "project-b"
)

// Hosts the upstream answers for.
var Hosts = []string{"api.github.com", "github.com", "api.billing.test", "x.training.test", "training.test",
	"api.notes.test", "plain.example.com", "evilgithub.com"}

// Kit is one test world.
type Kit struct {
	T          testing.TB
	Admin      ed25519.PrivateKey
	Control    ed25519.PrivateKey
	NodePub    *[32]byte
	NodePriv   *[32]byte
	GatewayCA  *ca.Authority
	GatewayPEM []byte
	Upstream   *httptest.Server
	upstreamCA *ca.Authority
	Pool       *x509.CertPool // trusts the gateway CA and the upstream CA

	mu   sync.Mutex
	last *Seen
	hits int
}

// Seen is what the upstream received.
type Seen struct {
	Host, Method, Path, RawQuery, Proto, Body string
	Header                                    http.Header
}

// Echo is what the upstream answers.
type Echo struct {
	Host   string      `json:"host"`
	Path   string      `json:"path"`
	Query  string      `json:"query"`
	Header http.Header `json:"header"`
	Body   string      `json:"body"`
	Proto  string      `json:"proto"`
}

// New builds a kit and starts its upstream.
func New(t testing.TB) *Kit {
	t.Helper()
	k := &Kit{T: t}
	_, k.Admin, _ = ed25519.GenerateKey(rand.Reader)
	_, k.Control, _ = ed25519.GenerateKey(rand.Reader)
	var err error
	if k.NodePub, k.NodePriv, err = gw.GenerateNodeKey(); err != nil {
		t.Fatal(err)
	}
	gwCert, gwKey, err := ca.NewRoot("test gateway CA", []string{"api.github.com", "github.com", "api.billing.test",
		"*.training.test", "api.notes.test"})
	must(t, err)
	k.GatewayPEM = gwCert
	k.GatewayCA, err = ca.Parse(gwCert, gwKey)
	must(t, err)
	upCert, upKey, err := ca.NewRoot("test upstream CA", Hosts)
	must(t, err)
	k.upstreamCA, err = ca.Parse(upCert, upKey)
	must(t, err)
	k.Pool = x509.NewCertPool()
	k.Pool.AppendCertsFromPEM(gwCert)
	k.Pool.AppendCertsFromPEM(upCert)

	k.Upstream = httptest.NewUnstartedServer(http.HandlerFunc(k.serveUpstream))
	k.Upstream.EnableHTTP2 = true
	k.Upstream.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := h.ServerName
		if name == "" {
			name = "plain.example.com"
		}
		return k.upstreamCA.Leaf(name)
	}}
	k.Upstream.StartTLS()
	t.Cleanup(k.Upstream.Close)
	return k
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (k *Kit) serveUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	k.mu.Lock()
	k.last = &Seen{Host: r.Host, Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Proto: r.Proto,
		Body: string(body), Header: r.Header.Clone()}
	k.hits++
	k.mu.Unlock()
	switch r.URL.Path {
	case "/headers":
		// Like httpbin.org/headers: echoes request headers verbatim, so an
		// Authorization: Basic header comes back still base64-encoded.
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"headers": map[string]string{"Authorization": r.Header.Get("Authorization")}})
		return
	case "/sse":
		// Streams the real token split across two flushes, slowly: the
		// gateway must scrub it and still deliver the first event early.
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprint(w, "data: first\n\n")
		fl.Flush()
		time.Sleep(300 * time.Millisecond)
		fmt.Fprintf(w, "data: %s", GHToken[:10])
		fl.Flush()
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(w, "%s\n\n", GHToken[10:])
		return
	}
	// Echo everything, including credentials, so tests see scrubbing work.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
	json.NewEncoder(w).Encode(Echo{Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header,
		Body: string(body), Proto: r.Proto})
}

// Last returns the last request the upstream saw, and the total count.
func (k *Kit) Last() (*Seen, int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.last, k.hits
}

// Dial sends every upstream connection to the kit's upstream server, whatever
// the host name; TLS and SNI still say the real name.
func (k *Kit) Dial(_ context.Context, network, addr string) (net.Conn, error) {
	return net.Dial("tcp", k.Upstream.Listener.Addr().String())
}

// UpstreamTLS is the TLS config gwd uses to verify the fake upstream.
func (k *Kit) UpstreamTLS() *tls.Config { return &tls.Config{RootCAs: k.Pool} }

// Bundle returns the standard test bundle at the given version.
func (k *Kit) Bundle(version int64) *gw.Bundle {
	seal := func(v string) map[string][]byte {
		s, err := gw.Seal([]byte(v), k.NodePub)
		must(k.T, err)
		return map[string][]byte{NodeID: s}
	}
	return &gw.Bundle{
		Version: version, IssuedAt: time.Now(),
		Nodes:       []gw.Node{{ID: NodeID, PublicKey: k.NodePub[:]}},
		ControlKeys: []gw.ControlKey{{PublicKey: k.Control.Public().(ed25519.PublicKey), Projects: []string{"*"}, MaxTTL: 86400 * 30}},
		Secrets: []gw.Secret{
			{Name: "GH_TOKEN", Hosts: []string{"api.github.com", "github.com"}, BaseURL: "https://api.github.com", Version: 1, Sealed: seal(GHToken)},
			{Name: "BILLING_API_KEY", Prefix: "sk_live_", Hosts: []string{"api.billing.test"}, Methods: []string{"GET", "POST"}, Version: 1, Sealed: seal(BillingKey)},
			{Name: "TRAINING_API_KEY", Prefix: "trn-", Hosts: []string{"*.training.test"}, Version: 1, Sealed: seal(TrainingKey)},
			{Name: "NOTES_API_TOKEN", Hosts: []string{"api.notes.test"}, Version: 1, Sealed: seal(NotesToken)},
			{Name: "CANARY_GH", Hosts: []string{"api.github.com"}, Canary: true, Version: 1, Sealed: seal(CanaryValue)},
		},
		Projects: []gw.Project{
			{Name: ProjectMain, Secrets: []string{"GH_TOKEN", "BILLING_API_KEY", "TRAINING_API_KEY", "CANARY_GH"}},
			{Name: ProjectOther, Secrets: []string{"NOTES_API_TOKEN"}},
		},
	}
}

// Sign signs a bundle with the admin key.
func (k *Kit) Sign(b *gw.Bundle) *gw.Signed {
	s, err := gw.SignBundle(k.Admin, b)
	must(k.T, err)
	return s
}

// Token mints a box token with the control key.
func (k *Kit) Token(project, box string, ttl time.Duration) (string, gw.Claims) {
	now := time.Now()
	c := gw.Claims{ID: gw.NewTokenID(), Project: project, Box: box, IssuedAt: now.Unix(), Expires: now.Add(ttl).Unix()}
	tok, err := gw.MintToken(k.Control, c)
	must(k.T, err)
	return tok, c
}

// Client returns an HTTP client that uses proxyURL with project:token
// credentials and trusts the gateway CA, the upstream CA and extra roots.
func (k *Kit) Client(proxyURL, project, token string, extra *x509.Certificate) *http.Client {
	u, err := url.Parse(proxyURL)
	must(k.T, err)
	u.User = url.UserPassword(project, token)
	pool := k.Pool.Clone()
	if extra != nil {
		pool.AddCert(extra)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(u),
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
	}}
}

// ReadEcho decodes an upstream echo response.
func ReadEcho(t testing.TB, resp *http.Response) (Echo, string) {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	must(t, err)
	var e Echo
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("status %d, not an echo: %q", resp.StatusCode, raw)
	}
	return e, string(raw)
}

// NoValues fails if s contains any fake secret value.
func NoValues(t testing.TB, what, s string) {
	t.Helper()
	for _, v := range []string{GHToken, BillingKey, TrainingKey, NotesToken, CanaryValue} {
		if strings.Contains(s, v) {
			t.Fatalf("%s contains a real secret value", what)
		}
	}
}
