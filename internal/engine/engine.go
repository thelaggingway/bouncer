// Package engine applies the gateway's rules to one request: who the box is,
// which secrets it may use toward this host, swapping placeholders for real
// values anywhere in the request, refusing leaks and canaries, noting stray
// placeholders, and scrubbing real values out of the response.
package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// MaxBody is the largest text body that is searched and swapped in memory.
// Larger or compressed bodies stream through untouched.
const MaxBody = 5 << 20

var textTypes = []string{"json", "text", "xml", "x-www-form-urlencoded", "javascript", "graphql"}

// Secret is a bundle secret with its unsealed value.
type Secret struct {
	gw.Secret
	Value string
	ph    string
}

// State is an immutable snapshot of what a node enforces. A new State is
// built whenever the bundle or revocation list changes and swapped in whole,
// so requests never see half an update.
type State struct {
	Bundle  *gw.Bundle
	Rev     *gw.Revocations
	Secrets map[string]*Secret
	// Unsealed lists secrets this node could not decrypt (sealed before it was enrolled).
	Unsealed []string
	// MITMHosts are the patterns this node intercepts; everything else is a blind tunnel.
	MITMHosts []string

	revProjects, revBoxes, revSecrets map[string]bool
	scrub                             *Scrubber
}

// NewState unseals the bundle's secrets for this node and indexes revocations.
func NewState(b *gw.Bundle, rev *gw.Revocations, nodeID string, pub, priv *[32]byte) *State {
	if rev == nil {
		rev = &gw.Revocations{}
	}
	s := &State{Bundle: b, Rev: rev, Secrets: map[string]*Secret{},
		revProjects: set(rev.Projects), revBoxes: set(rev.Boxes), revSecrets: set(rev.Secrets)}
	for _, sec := range b.Secrets {
		val, err := gw.Unseal(sec.Sealed[nodeID], pub, priv)
		if err != nil {
			s.Unsealed = append(s.Unsealed, sec.Name)
			continue
		}
		s.Secrets[sec.Name] = &Secret{Secret: sec, Value: string(val), ph: sec.Placeholder()}
		if !sec.Canary {
			s.MITMHosts = append(s.MITMHosts, sec.Hosts...)
		}
	}
	s.scrub = newScrubber(s.Secrets)
	return s
}

// WithRevocations returns a copy of s enforcing a newer revocation list.
func (s *State) WithRevocations(rev *gw.Revocations) *State {
	n := *s
	n.Rev, n.revProjects, n.revBoxes, n.revSecrets = rev, set(rev.Projects), set(rev.Boxes), set(rev.Secrets)
	return &n
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// Authenticate checks a box token: signature, control-key policy, expiry,
// project existence and every kind of revocation.
func (s *State) Authenticate(token string, now time.Time) (gw.Claims, error) {
	c, err := gw.ParseTokenWithExtensions(token, s.Bundle, s.Rev.Extensions, now)
	switch {
	case err != nil:
		return c, err
	case s.Bundle.Project(c.Project) == nil:
		return c, fmt.Errorf("%w: unknown project", gw.ErrToken)
	case s.Rev.Tokens[c.ID] != 0:
		return c, fmt.Errorf("%w: token revoked", gw.ErrToken)
	case s.revProjects[c.Project]:
		return c, fmt.Errorf("%w: project revoked", gw.ErrToken)
	case s.revBoxes[c.Project+"/"+c.Box]:
		return c, fmt.Errorf("%w: box revoked", gw.ErrToken)
	}
	return c, nil
}

// Intercept reports whether CONNECTs to host should be decrypted. Only port
// 443 of a secret host is; everything else is a blind tunnel.
func (s *State) Intercept(host, port string) bool {
	return port == "443" && gw.HostMatches(host, s.MITMHosts)
}

// Granted returns the secrets project may inject toward host, regardless of method.
func (s *State) Granted(project, host string) []*Secret {
	p := s.Bundle.Project(project)
	if p == nil {
		return nil
	}
	var out []*Secret
	for _, name := range p.Secrets {
		sec := s.Secrets[name]
		if sec == nil || sec.Canary || s.revSecrets[name] || !gw.HostMatches(host, sec.Hosts) {
			continue
		}
		out = append(out, sec)
	}
	return out
}

// ReverseTarget returns the upstream base URL for reverse mode
// (/t/<token>/p/<NAME>/…): the secret's BaseURL, or https://<first host>.
// The project must be granted the secret and the URL must be one of its hosts.
func (s *State) ReverseTarget(project, name string) (*url.URL, error) {
	p := s.Bundle.Project(project)
	sec := s.Secrets[name]
	if p == nil || sec == nil || sec.Canary || s.revSecrets[name] || !slices.Contains(p.Secrets, name) {
		return nil, fmt.Errorf("secret %q is not available to project %q", name, project)
	}
	raw := sec.BaseURL
	if raw == "" && len(sec.Hosts) > 0 && !strings.HasPrefix(sec.Hosts[0], "*.") {
		raw = "https://" + sec.Hosts[0]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !gw.HostMatches(u.Hostname(), sec.Hosts) {
		return nil, fmt.Errorf("secret %q has no usable https base URL within its hosts", name)
	}
	return u, nil
}

// Result says what Prepare did to a request.
type Result struct {
	Kind   string   // swap | pass | leak | canary | denied
	Status int      // non-zero: refuse the request with this status
	Used   []string // secrets swapped in
	Stray  []string // placeholders left unswapped
	Note   string
}

// Prepare applies the rules to an outbound request in place: it refuses a
// request that carries a real value or touches a canary, swaps granted
// placeholders, and records stray ones. host is the upstream host name.
func (s *State) Prepare(r *http.Request, c gw.Claims, host string) Result {
	body, bodyOK := readTextBody(r)
	hs := haystacks(r, body)

	// A box should never hold a real value; if one shows up it leaked
	// somewhere, and forwarding it would hide that.
	for _, sec := range s.Secrets {
		if sec.Canary && (contains(hs, sec.ph) || contains(hs, sec.Value)) {
			return Result{Kind: "canary", Status: http.StatusForbidden, Note: "canary " + sec.Name}
		}
		if !sec.Canary && len(sec.Value) >= 8 && contains(hs, sec.Value) {
			return Result{Kind: "leak", Status: http.StatusForbidden, Note: "real value of " + sec.Name + " sent by a box"}
		}
	}

	var res Result
	for _, sec := range s.Granted(c.Project, host) {
		if !contains(hs, sec.ph) {
			continue
		}
		if len(sec.Methods) > 0 && !slices.Contains(sec.Methods, r.Method) {
			return Result{Kind: "denied", Status: http.StatusForbidden, Note: sec.Name + " is not allowed for " + r.Method}
		}
		body = swap(r, body, sec.ph, sec.Value, r.Header.Get("Content-Type"))
		res.Used = append(res.Used, sec.Name)
	}
	if bodyOK {
		setBody(r, body)
	}
	res.Stray = strays(r, body)
	res.Kind = "pass"
	if len(res.Used) > 0 {
		res.Kind = "swap"
		// Ask upstream for an uncompressed response so it can be scrubbed.
		r.Header.Del("Accept-Encoding")
	}
	return res
}

// readTextBody buffers a small, uncompressed text body so it can be searched
// and rewritten. Anything else is left streaming as it was.
func readTextBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody || r.Header.Get("Content-Encoding") != "" ||
		r.ContentLength > MaxBody || !isText(r.Header.Get("Content-Type")) {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(nil)) // the upstream request fails on the short body
		return nil, false
	}
	if len(b) > MaxBody { // chunked and too big: put back what was read and stream the rest
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
		return nil, false
	}
	r.Body.Close()
	setBody(r, b)
	return b, true
}

func setBody(r *http.Request, b []byte) {
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	if r.Header.Get("Content-Length") != "" {
		r.Header.Set("Content-Length", fmt.Sprint(len(b)))
	}
}

func isText(ctype string) bool {
	ctype = strings.ToLower(ctype)
	for _, t := range textTypes {
		if strings.Contains(ctype, t) {
			return true
		}
	}
	return false
}

// haystacks returns every request part a placeholder can hide in, including
// the decoded form of HTTP Basic credentials (git sends tokens that way).
func haystacks(r *http.Request, body []byte) []string {
	hs := []string{r.URL.EscapedPath(), r.URL.RawQuery, string(body)}
	if q, err := url.QueryUnescape(r.URL.RawQuery); err == nil {
		hs = append(hs, q)
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			hs = append(hs, v)
			if dec, ok := basic(v); ok {
				hs = append(hs, dec)
			}
		}
	}
	return hs
}

func contains(hs []string, needle string) bool {
	if needle == "" {
		return false
	}
	for _, h := range hs {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

func basic(v string) (string, bool) {
	if len(v) < 6 || !strings.EqualFold(v[:6], "basic ") {
		return "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:]))
	return string(dec), err == nil
}

// swap replaces ph with real everywhere in the request and returns the new body.
func swap(r *http.Request, body []byte, ph, real, ctype string) []byte {
	for name, vs := range r.Header {
		for i, v := range vs {
			if dec, ok := basic(v); ok && strings.Contains(dec, ph) {
				vs[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(dec, ph, real)))
				continue
			}
			vs[i] = strings.ReplaceAll(v, ph, real)
		}
		r.Header[name] = vs
	}
	if p := r.URL.EscapedPath(); strings.Contains(p, ph) {
		raw := strings.ReplaceAll(p, ph, url.PathEscape(real))
		if dec, err := url.PathUnescape(raw); err == nil {
			r.URL.Path, r.URL.RawPath = dec, raw
		}
	}
	r.URL.RawQuery = strings.ReplaceAll(r.URL.RawQuery, ph, url.QueryEscape(real))
	// Encode the value the way the body format needs, so a key containing
	// '+', '/' or '"' arrives intact.
	inBody := real
	switch ctype = strings.ToLower(ctype); {
	case strings.Contains(ctype, "x-www-form-urlencoded"):
		inBody = url.QueryEscape(real)
	case strings.Contains(ctype, "json"):
		inBody = jsonEscape(real)
	}
	return bytes.ReplaceAll(body, []byte(ph), []byte(inBody))
}

func jsonEscape(v string) string {
	b, _ := json.Marshal(v)
	return string(b[1 : len(b)-1])
}

// strays finds placeholder markers still in the request after swapping: the
// box sent a placeholder to a host or project it isn't granted for. They are
// harmless (only a placeholder leaves) but show a misconfigured tool or a
// box probing where its keys go.
func strays(r *http.Request, body []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range haystacks(r, body) {
		for _, m := range gw.MarkerRE.FindAllStringSubmatch(h, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// Scrubber returns the scrubber for every secret this node holds: a response
// may echo any of them, not only the ones this request used.
func (s *State) Scrubber() *Scrubber { return s.scrub }

func newScrubber(secrets map[string]*Secret) *Scrubber {
	sc := &Scrubber{}
	add := func(list *[][2][]byte, form, ph string) {
		if !slices.ContainsFunc(*list, func(p [2][]byte) bool { return string(p[0]) == form }) {
			*list = append(*list, [2][]byte{[]byte(form), []byte(ph)})
		}
	}
	for _, sec := range secrets {
		if len(sec.Value) < 8 { // a very short value would scrub ordinary text
			continue
		}
		// The forms an upstream may echo it in: raw, URL-encoded, JSON-escaped.
		for _, form := range []string{sec.Value, url.QueryEscape(sec.Value), jsonEscape(sec.Value)} {
			add(&sc.text, form, sec.ph)
		}
		// Base64 safety net: the run of characters that encodes the value at
		// each of the three byte alignments, in both alphabets. It appears
		// whenever the value sits anywhere inside base64 data that the token
		// pass could not decode (an odd boundary, a line-wrapped blob).
		for shift := range 3 {
			chunk := sec.Value[shift:]
			chunk = chunk[:len(chunk)/3*3]
			if len(chunk) < 12 { // shorter runs would match unrelated base64
				continue
			}
			add(&sc.frags, base64.StdEncoding.EncodeToString([]byte(chunk)), sec.ph)
			add(&sc.frags, base64.URLEncoding.EncodeToString([]byte(chunk)), sec.ph)
		}
	}
	// Longest first, so a value that contains another is replaced whole.
	for _, l := range [][][2][]byte{sc.text, sc.frags} {
		slices.SortFunc(l, func(a, b [2][]byte) int { return len(b[0]) - len(a[0]) })
	}
	return sc
}

// Scrubber replaces real secret values with their placeholders, including
// values echoed back inside base64 (such as "Authorization: Basic …").
type Scrubber struct {
	text  [][2][]byte // raw, URL-encoded and JSON-escaped values
	frags [][2][]byte // base64 runs of each value (fallback)
}

// b64Token is a run that may be base64 in either alphabet, with padding,
// possibly wrapped across lines (MIME, PEM); Go's decoders skip \r and \n.
var b64Token = regexp.MustCompile(`[A-Za-z0-9+/_-]{8,}(?:\r?\n[A-Za-z0-9+/_-]+)*={0,2}`)

var b64Encodings = []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}

// Bytes scrubs one buffer: base64 tokens that decode to text holding a value
// are decoded, scrubbed and re-encoded in their own alphabet (so an echoed
// Basic header still decodes, to "user:gw_ph_NAME"); then raw values and
// any leftover base64 runs are replaced.
func (sc *Scrubber) Bytes(buf []byte) []byte {
	if len(sc.text) == 0 {
		return buf
	}
	buf = b64Token.ReplaceAllFunc(buf, func(tok []byte) []byte {
		for _, enc := range b64Encodings {
			dec, err := enc.DecodeString(string(tok))
			if err != nil {
				continue
			}
			if out := replaceAll(dec, sc.text); !bytes.Equal(out, dec) {
				return []byte(enc.EncodeToString(out))
			}
			return tok
		}
		return tok
	})
	return replaceAll(replaceAll(buf, sc.text), sc.frags)
}

func replaceAll(buf []byte, pairs [][2][]byte) []byte {
	for _, p := range pairs {
		if bytes.Contains(buf, p[0]) {
			buf = bytes.ReplaceAll(buf, p[0], p[1])
		}
	}
	return buf
}

// String scrubs one string.
func (sc *Scrubber) String(v string) string { return string(sc.Bytes([]byte(v))) }

// Response scrubs a response's headers and, when it is not compressed, its
// body as it streams. Returns whether the body is wrapped.
func (sc *Scrubber) Response(resp *http.Response) bool {
	for name, vs := range resp.Header {
		for i, v := range vs {
			vs[i] = sc.String(v)
		}
		resp.Header[name] = vs
	}
	if resp.Body == nil || resp.Body == http.NoBody || resp.Header.Get("Content-Encoding") != "" || len(sc.text) == 0 {
		return false
	}
	resp.Body = &scrubReader{src: resp.Body, sc: sc}
	// Placeholders differ in length from real values.
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	return true
}

// scrubReader replaces values in a stream without buffering more than it
// must: it holds back only a tail that could be the start of a value or an
// unfinished base64 token, so server-sent events still arrive as they are
// produced.
type scrubReader struct {
	src     io.ReadCloser
	sc      *Scrubber
	pend    []byte
	out     []byte
	err     error
	scratch [32 << 10]byte
}

func (s *scrubReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			if len(s.pend) > 0 {
				s.out, s.pend = s.pend, nil
				break
			}
			return 0, s.err
		}
		n, err := s.src.Read(s.scratch[:])
		s.err = err
		buf := append(s.pend, s.scratch[:n]...)
		hold := 0
		if err == nil {
			hold = s.tail(buf)
		}
		// Scrub only what is released: a token cut at the chunk edge is
		// scrubbed whole on the next round.
		buf = append(s.sc.Bytes(buf[:len(buf)-hold]), buf[len(buf)-hold:]...)
		s.out = buf[:len(buf)-hold]
		s.pend = append([]byte(nil), buf[len(buf)-hold:]...)
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// maxHold caps the base64 tail held back, so one huge blob without
// separators still streams (the fragment pass covers it).
const maxHold = 16 << 10

// tail returns how many trailing bytes to hold for the next read: an
// unfinished base64 token, or a proper prefix of any raw value.
func (s *scrubReader) tail(buf []byte) int {
	best := 0
	for i := len(buf) - 1; i >= 0 && best < maxHold && isB64Char(buf[i]); i-- {
		best++
	}
	if best == maxHold {
		best = 0
	}
	for _, pr := range s.sc.text {
		v := pr[0]
		for k := min(len(v)-1, len(buf)); k > best; k-- {
			if bytes.HasSuffix(buf, v[:k]) {
				best = k
				break
			}
		}
	}
	return best
}

func isB64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '+' || c == '/' || c == '_' || c == '-' || c == '='
}

func (s *scrubReader) Close() error { return s.src.Close() }
