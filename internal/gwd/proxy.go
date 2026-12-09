package gwd

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/engine"
	"github.com/thelaggingway/bouncer/internal/gw"
)

// Handler serves both listeners: CONNECT (explicit proxy mode), reverse mode
// under /t/<token>/p/<NAME>/…, and /healthz for the box-side RTT probe.
func (n *Node) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			n.serveConnect(w, r)
		case r.URL.IsAbs():
			// Absolute-form means plain http:// through the proxy; secrets never travel in cleartext.
			http.Error(w, "only https:// destinations are proxied", http.StatusMethodNotAllowed)
		case strings.HasPrefix(r.URL.Path, "/t/"):
			n.serveReverse(w, r)
		case r.URL.Path == "/healthz":
			if n.State() == nil {
				http.Error(w, "no bundle yet", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintln(w, "ok")
		default:
			http.NotFound(w, r)
		}
	})
}

// proxyCreds reads "Proxy-Authorization: Basic base64(<project>:<token>)".
func proxyCreds(r *http.Request) (project, token string) {
	v := r.Header.Get("Proxy-Authorization")
	if len(v) < 6 || !strings.EqualFold(v[:6], "basic ") {
		return "", ""
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:]))
	if err != nil {
		return "", ""
	}
	project, token, _ = strings.Cut(string(dec), ":")
	return project, token
}

func (n *Node) serveConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	st := n.State()
	if st == nil {
		http.Error(w, "gateway has no configuration yet", http.StatusServiceUnavailable)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	host = strings.ToLower(host)
	project, token := proxyCreds(r)
	c, err := st.Authenticate(token, start)
	if err == nil && c.Project != project {
		err = errors.New("token belongs to another project")
	}
	if err != nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="gw"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		n.emit(gw.Event{Mode: "tunnel", Kind: "auth", Host: host, Method: "CONNECT", Status: 407,
			Project: clip(project, 64), Note: err.Error()})
		return
	}
	ev := gw.Event{Mode: "tunnel", Kind: "tunnel", Project: c.Project, Box: c.Box, TokenID: c.ID,
		Host: host, Method: "CONNECT", Status: 200}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT needs HTTP/1.1 to the proxy", http.StatusHTTPVersionNotSupported)
		return
	}
	if st.Intercept(host, port) {
		raw, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		raw.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		n.mitm(&bufConn{Conn: raw, r: brw.Reader}, token, host)
		return
	}
	// Blind tunnel. Dial before answering so a dead upstream is a clean 502.
	up, err := n.dial(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		ev.Kind, ev.Status, ev.Note = "error", 502, err.Error()
		n.emit(ev)
		return
	}
	raw, brw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	raw.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	untrack := n.track(raw, token)
	ev.Bytes = splice(&bufConn{Conn: raw, r: brw.Reader}, up)
	untrack()
	ev.LatencyMS = ms(time.Since(start))
	n.emit(ev)
}

// splice copies both ways until either side ends, then closes both, so a
// revocation that closes the box side also frees the upstream side.
func splice(a, b net.Conn) int64 {
	var once sync.Once
	stop := func() { once.Do(func() { a.Close(); b.Close() }) }
	var up int64
	done := make(chan struct{})
	go func() {
		up, _ = io.Copy(b, a)
		stop()
		close(done)
	}()
	down, _ := io.Copy(a, b)
	stop()
	<-done
	return up + down
}

// mitm terminates the box's TLS with a leaf from the name-constrained CA and
// serves HTTP/1.1 or HTTP/2 (by ALPN) on the decrypted stream.
func (n *Node) mitm(raw net.Conn, token, host string) {
	untrack := n.track(raw, token)
	defer untrack()
	closed := &notifyConn{Conn: raw, done: make(chan struct{})}
	tc := tls.Server(closed, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		// Certify the CONNECT host, whatever the SNI says, so a box cannot
		// obtain a certificate for a name it did not connect to.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return n.cfg.CA.Leaf(host) },
	})
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		n.Metrics.Inc("gw_mitm_handshake_errors_total")
		tc.Close()
		return
	}
	tc.SetDeadline(time.Time{})
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.serveIntercepted(w, r, token, host) }),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	// With no TLSConfig, Serve enables its bundled HTTP/2 for conns that
	// negotiated "h2" (net/http server.go shouldConfigureHTTP2ForServe).
	srv.Serve(&oneConnListener{conn: tc, done: closed.done})
}

func (n *Node) serveIntercepted(w http.ResponseWriter, r *http.Request, token, host string) {
	st := n.State()
	// Re-check on every request: a tunnel can outlive its token's revocation
	// by a few milliseconds, but never serve a request after it.
	c, err := st.Authenticate(token, time.Now())
	if err != nil {
		http.Error(w, "box token is no longer valid", http.StatusForbidden)
		n.emit(gw.Event{Mode: "proxy", Kind: "auth", Host: host, Method: r.Method, Status: 403, Note: err.Error()})
		return
	}
	r.URL.Scheme, r.URL.Host = "https", host
	n.forward(w, r, st, c, "proxy", host)
}

func (n *Node) serveReverse(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	st := n.State()
	if st == nil {
		http.Error(w, "gateway has no configuration yet", http.StatusServiceUnavailable)
		return
	}
	// /t/<token>/env, /t/<token>/init, /t/<token>/ca.pem, or /t/<token>/p/<NAME>/<rest>
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/t/")
	token, rest, _ := strings.Cut(rest, "/")
	if (rest == "env" || rest == "init" || rest == "ca.pem") && r.Method == http.MethodGet {
		c, err := st.Authenticate(token, start)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			n.emit(gw.Event{Mode: "reverse", Kind: "auth", Method: r.Method, Path: "/" + rest, Status: 401, Note: err.Error()})
			return
		}
		if rest == "ca.pem" {
			if n.cfg.CA == nil {
				http.Error(w, "CA not configured", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Cache-Control", "no-store")
			w.Write(n.cfg.CA.CertPEM())
			n.emit(gw.Event{Mode: "reverse", Kind: "bootstrap", Project: c.Project, Box: c.Box, TokenID: c.ID, Method: r.Method, Path: "/ca.pem", Status: 200})
			return
		}
		n.serveBootstrap(w, r, st, c, token, rest == "init")
		return
	}
	rest, okP := strings.CutPrefix(rest, "p/")
	name, rest, _ := strings.Cut(rest, "/")
	c, err := st.Authenticate(token, start)
	if err != nil || !okP {
		if err == nil {
			err = errors.New("path must be /t/<token>/p/<NAME>/…")
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		n.emit(gw.Event{Mode: "reverse", Kind: "auth", Method: r.Method, Status: 401, Note: err.Error()})
		return
	}
	base, err := st.ReverseTarget(c.Project, name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		n.emit(gw.Event{Mode: "reverse", Kind: "denied", Project: c.Project, Box: c.Box, TokenID: c.ID,
			Method: r.Method, Status: 403, Note: err.Error()})
		return
	}
	raw := strings.TrimSuffix(base.EscapedPath(), "/") + "/" + rest
	path, err := url.PathUnescape(raw)
	if err != nil {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	r.URL = &url.URL{Scheme: base.Scheme, Host: base.Host, Path: path, RawPath: raw, RawQuery: r.URL.RawQuery}
	n.forward(w, r, st, c, "reverse", base.Hostname())
}

// serveBootstrap emits a shell snippet (/env for eval, /init for `curl ... | bash`)
// containing ONLY placeholders and reverse-mode base URLs for the token's folder.
func (n *Node) serveBootstrap(w http.ResponseWriter, r *http.Request, st *engine.State, c gw.Claims, token string, persist bool) {
	p := st.Bundle.Project(c.Project)
	if p == nil {
		http.Error(w, "unknown project", http.StatusForbidden)
		return
	}
	revURL := ""
	proxyURL := ""
	if node := st.Bundle.Node(n.cfg.NodeID); node != nil {
		if node.ReverseURL != "" {
			revURL = strings.TrimRight(node.ReverseURL, "/")
		}
		if isPublicProxyURL(node.ProxyURL) || (n.cfg.LocalBoxes && node.ProxyURL != "") {
			proxyURL = strings.TrimRight(node.ProxyURL, "/")
		}
	}
	if revURL == "" && r.Host != "" {
		revURL = "https://" + r.Host
	}
	base := revURL + "/t/" + token + "/p"

	var authProxyURL, noProxy string
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			u.User = url.UserPassword(c.Project, token)
			authProxyURL = u.String()
			noProxy = buildNoProxy(revURL, u.Hostname())
		}
	}

	granted := map[string]bool{}
	var exports strings.Builder
	fmt.Fprintf(&exports, "# Bouncer box env for %s/%s (placeholders only; never real keys)\n", c.Project, c.Box)
	fmt.Fprintf(&exports, "export GW_PROJECT=%q\n", c.Project)
	fmt.Fprintf(&exports, "export GW_TOKEN=%q\n", token)
	fmt.Fprintf(&exports, "export GW_REVERSE_NODES=%q\n", revURL)
	if authProxyURL != "" {
		fmt.Fprintf(&exports, "export HTTPS_PROXY=%q\n", authProxyURL)
		fmt.Fprintf(&exports, "export https_proxy=%q\n", authProxyURL)
		fmt.Fprintf(&exports, "export NO_PROXY=%q\n", noProxy)
		fmt.Fprintf(&exports, "export no_proxy=%q\n", noProxy)
		exports.WriteString("export NODE_USE_ENV_PROXY=1\n")
		exports.WriteString("if [ -f \"$HOME/.bouncer-ca-bundle.pem\" ]; then\n")
		exports.WriteString("  export SSL_CERT_FILE=\"$HOME/.bouncer-ca-bundle.pem\"\n")
		exports.WriteString("  export CURL_CA_BUNDLE=\"$HOME/.bouncer-ca-bundle.pem\"\n")
		exports.WriteString("  export REQUESTS_CA_BUNDLE=\"$HOME/.bouncer-ca-bundle.pem\"\n")
		exports.WriteString("  export GIT_SSL_CAINFO=\"$HOME/.bouncer-ca-bundle.pem\"\n")
		exports.WriteString("fi\n")
		exports.WriteString("if [ -f \"$HOME/.bouncer-ca.pem\" ]; then\n")
		exports.WriteString("  export NODE_EXTRA_CA_CERTS=\"$HOME/.bouncer-ca.pem\"\n")
		exports.WriteString("fi\n")
	}
	count := 0
	for _, name := range p.Secrets {
		sec := st.Bundle.Secret(name)
		if sec == nil || sec.Canary {
			continue
		}
		granted[name] = true
		fmt.Fprintf(&exports, "export %s=%q\n", name, sec.Placeholder())
		count++
	}
	if granted["CLAUDE_CODE_OAUTH_TOKEN"] {
		fmt.Fprintf(&exports, "export ANTHROPIC_BASE_URL=%q\n", base+"/CLAUDE_CODE_OAUTH_TOKEN")
	} else if granted["ANTHROPIC_API_KEY"] {
		fmt.Fprintf(&exports, "export ANTHROPIC_BASE_URL=%q\n", base+"/ANTHROPIC_API_KEY")
	}
	if granted["OPENAI_API_KEY"] {
		fmt.Fprintf(&exports, "export OPENAI_BASE_URL=%q\n", base+"/OPENAI_API_KEY/v1")
	}
	if granted["HF_TOKEN"] {
		fmt.Fprintf(&exports, "export HF_ENDPOINT=%q\n", base+"/HF_TOKEN")
	}
	if granted["PARADEV_HOST_KEY"] {
		fmt.Fprintf(&exports, "export SUPERSET_API_URL=%q\n", base+"/PARADEV_HOST_KEY")
	}
	exports.WriteString("bouncer_url() { printf '%s/t/%s/p/%s\\n' \"$GW_REVERSE_NODES\" \"$GW_TOKEN\" \"$1\"; }\n")

	var gitLines strings.Builder
	if granted["GH_TOKEN"] {
		fmt.Fprintf(&gitLines, "if command -v git >/dev/null 2>&1; then\n")
		fmt.Fprintf(&gitLines, "  git config --global url.%q.insteadOf https://github.com/\n", base+"/GH_TOKEN/")
		fmt.Fprintf(&gitLines, "  git config --global credential.helper '!f() { echo username=x-access-token; echo password=$GH_TOKEN; }; f'\n")
		fmt.Fprintf(&gitLines, "fi\n")
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !persist {
		io.WriteString(w, exports.String())
		io.WriteString(w, gitLines.String())
		n.emit(gw.Event{Mode: "reverse", Kind: "bootstrap", Project: c.Project, Box: c.Box, TokenID: c.ID, Method: r.Method, Path: "/env", Status: 200})
		return
	}

	var script strings.Builder
	script.WriteString("#!/usr/bin/env bash\nset -euo pipefail\numask 077\n")
	if authProxyURL != "" && n.cfg.CA != nil {
		fmt.Fprintf(&script, "curl -fsSL %q -o \"$HOME/.bouncer-ca.pem\"\n", revURL+"/t/"+token+"/ca.pem")
		script.WriteString("chmod 644 \"$HOME/.bouncer-ca.pem\"\n")
		script.WriteString("SYS_CA=''\n")
		script.WriteString("for cand in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do\n")
		script.WriteString("  if [ -r \"$cand\" ]; then SYS_CA=\"$cand\"; break; fi\n")
		script.WriteString("done\n")
		script.WriteString("if [ -n \"$SYS_CA\" ]; then\n")
		script.WriteString("  cat \"$SYS_CA\" \"$HOME/.bouncer-ca.pem\" > \"$HOME/.bouncer-ca-bundle.pem\"\n")
		script.WriteString("else\n")
		script.WriteString("  cp \"$HOME/.bouncer-ca.pem\" \"$HOME/.bouncer-ca-bundle.pem\"\n")
		script.WriteString("fi\n")
		script.WriteString("chmod 644 \"$HOME/.bouncer-ca-bundle.pem\"\n")
	}
	script.WriteString("cat > \"$HOME/.bouncer.env\" <<'BOUNCER_ENV_EOF'\n")
	script.WriteString(exports.String())
	script.WriteString("BOUNCER_ENV_EOF\n")
	script.WriteString("chmod 600 \"$HOME/.bouncer.env\"\n")
	script.WriteString("for rc in \"$HOME/.bashrc\" \"$HOME/.zshrc\"; do\n")
	script.WriteString("  if [[ -f \"$rc\" ]] || [[ \"$rc\" == \"$HOME/.bashrc\" ]]; then\n")
	script.WriteString("    grep -qF '.bouncer.env' \"$rc\" 2>/dev/null || printf '\\n[ -f \"$HOME/.bouncer.env\" ] && . \"$HOME/.bouncer.env\"\\n' >> \"$rc\"\n")
	script.WriteString("  fi\n")
	script.WriteString("done\n")
	script.WriteString(". \"$HOME/.bouncer.env\"\n")
	script.WriteString(gitLines.String())
	fmt.Fprintf(&script, "echo 'Bouncer configured for %s/%s (%d secrets).'\n", c.Project, c.Box, count)
	script.WriteString("echo 'Run in this shell: source ~/.bouncer.env'\n")
	io.WriteString(w, script.String())
	n.emit(gw.Event{Mode: "reverse", Kind: "bootstrap", Project: c.Project, Box: c.Box, TokenID: c.ID, Method: r.Method, Path: "/init", Status: 200})
}

// forward applies the rules to r (already pointing at the upstream URL),
// sends it, and scrubs the response on its way back.
func (n *Node) forward(w http.ResponseWriter, r *http.Request, st *engine.State, c gw.Claims, mode, host string) {
	start := time.Now()
	ev := gw.Event{Mode: mode, Project: c.Project, Box: c.Box, TokenID: c.ID, Host: host,
		Method: r.Method, Path: clip(r.URL.Path, 200)} // taken before swapping, never the query
	r.Header.Del("Proxy-Authorization")
	res := st.Prepare(r, c, host)
	ev.Kind, ev.Secrets, ev.Stray, ev.Note = res.Kind, res.Used, res.Stray, res.Note
	if res.Status != 0 {
		ev.Status = res.Status
		http.Error(w, "refused by the credential gateway: "+res.Kind, res.Status)
		n.emit(ev)
		return
	}
	cw := &countWriter{ResponseWriter: w}
	rp := &httputil.ReverseProxy{
		// Rewrite (unlike Director) adds no X-Forwarded-* headers, so the
		// upstream learns nothing about boxes or the gateway.
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.Out.Host = pr.Out.URL.Host },
		Transport:     n.transport,
		FlushInterval: -1, // stream SSE and chunked responses as they arrive
		ModifyResponse: func(resp *http.Response) error {
			ev.Status = resp.StatusCode
			if resp.StatusCode != http.StatusSwitchingProtocols {
				st.Scrubber().Response(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err // url.Error quotes the URL, which now holds real values
			}
			ev.Kind, ev.Status, ev.Note = "error", http.StatusBadGateway, err.Error()
			http.Error(w, "upstream error", http.StatusBadGateway)
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	rp.ServeHTTP(cw, r)
	ev.Bytes, ev.LatencyMS = cw.n, ms(time.Since(start))
	n.emit(ev)
}

// --- small helpers ---------------------------------------------------------------------

// bufConn replays bytes the HTTP server buffered past the CONNECT line (a
// client may send its TLS hello without waiting for the 200).
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type notifyConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *notifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// oneConnListener hands one connection to http.Server.Serve and then blocks
// until it closes, which ends Serve.
type oneConnListener struct {
	conn net.Conn
	done chan struct{}
	used bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if !l.used {
		l.used = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type countWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	k, err := w.ResponseWriter.Write(p)
	w.n += int64(k)
	return k, err
}

// Unwrap lets http.ResponseController reach Flush and Hijack underneath.
func (w *countWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func isPublicProxyURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

func buildNoProxy(revURL, proxyHost string) string {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		for _, existing := range hosts {
			if existing == h {
				return
			}
		}
		hosts = append(hosts, h)
	}
	if u, err := url.Parse(revURL); err == nil {
		add(u.Hostname())
	}
	add(proxyHost)
	for _, bulk := range []string{
		"objects.githubusercontent.com",
		"codeload.github.com",
		"cdn-lfs.huggingface.co",
		"cdn-lfs-us-1.huggingface.co",
		"cas-bridge.xethub.hf.co",
		"cas-server.xethub.hf.co",
		"transfer.xethub.hf.co",
		"registry.npmjs.org",
		"pypi.org",
		"files.pythonhosted.org",
		"proxy.golang.org",
	} {
		add(bulk)
	}
	return strings.Join(hosts, ",")
}
