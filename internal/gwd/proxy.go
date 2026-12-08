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
	// /t/<token>/p/<NAME>/<rest>
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/t/")
	token, rest, _ := strings.Cut(rest, "/")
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
