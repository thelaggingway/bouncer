// Package gw holds the wire formats shared by the data plane (gwd), the control
// plane (gwcp) and the admin CLI (gwctl): the admin-signed bundle, the
// control-key-signed revocation list, box tokens, sealed secrets, placeholders
// and audit events.
//
// Trust model: the admin Ed25519 key is offline (gwctl on a laptop) and is the
// only key that can change which secrets exist, where they may go and which
// projects get them. The control plane holds a narrower control key that can
// only mint box tokens (for the projects and TTL the bundle allows it) and
// publish revocations, which can only take access away.
package gw

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Signature domains keep a signature for one kind of document from being
// replayed as another.
const (
	bundleDomain = "bouncer-bundle-v1\n"
	revDomain    = "bouncer-revocations-v1\n"
	tokenDomain  = "bouncer-token-v1\n"
)

// Bundle is the complete data-plane configuration. Secret values inside it are
// sealed to each node's X25519 key, so the control plane that stores and
// serves it can read none of them.
type Bundle struct {
	Version     int64        `json:"version"`
	IssuedAt    time.Time    `json:"issued_at"`
	Nodes       []Node       `json:"nodes"`
	ControlKeys []ControlKey `json:"control_keys"`
	Secrets     []Secret     `json:"secrets"`
	Projects    []Project    `json:"projects"`
}

// Node is a data-plane node allowed to unseal secrets.
type Node struct {
	ID         string `json:"id"`
	PublicKey  []byte `json:"public_key"`            // X25519, 32 bytes
	ProxyURL   string `json:"proxy_url,omitempty"`   // e.g. https://gw-node-1.example.com:8443, for box env
	ReverseURL string `json:"reverse_url,omitempty"` // e.g. https://gw-node-1.example.com
}

// ControlKey is a control-plane key allowed to mint tokens for Projects
// ("*" means all) with a lifetime of at most MaxTTL seconds, and to sign
// revocation lists.
type ControlKey struct {
	PublicKey ed25519.PublicKey `json:"public_key"`
	Projects  []string          `json:"projects"`
	MaxTTL    int64             `json:"max_ttl_seconds"`
}

// Allows reports whether the key may mint tokens for project.
func (k ControlKey) Allows(project string) bool {
	return slices.Contains(k.Projects, "*") || slices.Contains(k.Projects, project)
}

// Secret is one upstream credential and the policy for injecting it.
type Secret struct {
	Name    string            `json:"name"`
	Hosts   []string          `json:"hosts"`              // where the real value may be sent
	Prefix  string            `json:"prefix,omitempty"`   // format-preserving placeholder prefix, e.g. "sk_live_"
	BaseURL string            `json:"base_url,omitempty"` // upstream for reverse mode /t/<token>/p/<NAME>/
	Methods []string          `json:"methods,omitempty"`  // empty: any method
	Canary  bool              `json:"canary,omitempty"`   // never injected; any use is an alarm
	Version int64             `json:"version"`
	Updated time.Time         `json:"updated"`
	Sealed  map[string][]byte `json:"sealed"` // node id → sealed value
}

// Placeholder is the stand-in value boxes see for this secret.
func (s Secret) Placeholder() string { return Placeholder(s.Name, s.Prefix) }

// Project is a set of boxes sharing the same secret grants.
type Project struct {
	Name    string   `json:"name"`
	Secrets []string `json:"secrets"`
}

// Project returns the named project or nil.
func (b *Bundle) Project(name string) *Project {
	for i := range b.Projects {
		if b.Projects[i].Name == name {
			return &b.Projects[i]
		}
	}
	return nil
}

// Secret returns the named secret or nil.
func (b *Bundle) Secret(name string) *Secret {
	for i := range b.Secrets {
		if b.Secrets[i].Name == name {
			return &b.Secrets[i]
		}
	}
	return nil
}

// Node returns the named node or nil.
func (b *Bundle) Node(id string) *Node {
	for i := range b.Nodes {
		if b.Nodes[i].ID == id {
			return &b.Nodes[i]
		}
	}
	return nil
}

// Revocations is a full snapshot of everything that is switched off. It only
// ever removes access, which is why the control plane may sign it.
type Revocations struct {
	Seq        int64            `json:"seq"`
	IssuedAt   time.Time        `json:"issued_at"`
	Tokens     map[string]int64 `json:"tokens,omitempty"`     // token id → expiry (unix); dropped after expiry
	Extensions map[string]int64 `json:"extensions,omitempty"` // token id → extended expiry (unix); dropped after expiry
	Projects   []string         `json:"projects,omitempty"`
	Boxes      []string         `json:"boxes,omitempty"` // "project/box"
	Secrets    []string         `json:"secrets,omitempty"`
}

// Signed wraps a JSON document and an Ed25519 signature over it.
type Signed struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

func sign(domain string, priv ed25519.PrivateKey, v any) (*Signed, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &Signed{Payload: payload, Sig: ed25519.Sign(priv, append([]byte(domain), payload...))}, nil
}

func (s *Signed) verify(domain string, pub ed25519.PublicKey) bool {
	return s != nil && len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, append([]byte(domain), s.Payload...), s.Sig)
}

// ErrSignature means a document was not signed by a trusted key.
var ErrSignature = errors.New("signature does not verify")

// SignBundle signs a bundle with the admin key.
func SignBundle(admin ed25519.PrivateKey, b *Bundle) (*Signed, error) {
	return sign(bundleDomain, admin, b)
}

// OpenBundle verifies a bundle against the pinned admin key and decodes it.
func OpenBundle(s *Signed, admin ed25519.PublicKey) (*Bundle, error) {
	if !s.verify(bundleDomain, admin) {
		return nil, fmt.Errorf("bundle: %w", ErrSignature)
	}
	var b Bundle
	if err := json.Unmarshal(s.Payload, &b); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	return &b, nil
}

// SignRevocations signs a revocation snapshot with a control key.
func SignRevocations(control ed25519.PrivateKey, r *Revocations) (*Signed, error) {
	return sign(revDomain, control, r)
}

// OpenRevocations verifies a revocation snapshot against the bundle's control keys.
func OpenRevocations(s *Signed, b *Bundle) (*Revocations, error) {
	for _, k := range b.ControlKeys {
		if s.verify(revDomain, k.PublicKey) {
			var r Revocations
			if err := json.Unmarshal(s.Payload, &r); err != nil {
				return nil, fmt.Errorf("revocations: %w", err)
			}
			return &r, nil
		}
	}
	return nil, fmt.Errorf("revocations: %w", ErrSignature)
}

// Claims are the contents of a box token.
type Claims struct {
	ID       string `json:"id"`
	Project  string `json:"p"`
	Box      string `json:"b"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// TokenPrefix starts every box token, so leaked tokens are easy to grep for.
const TokenPrefix = "gwt1."

// MintToken signs claims with a control key. The token is URL-safe (it is
// also embedded in reverse-mode paths) and contains no ':' (it is the
// password half of Proxy-Authorization).
func MintToken(control ed25519.PrivateKey, c Claims) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(control, append([]byte(tokenDomain), payload...))
	return TokenPrefix + b64url.EncodeToString(payload) + "." + b64url.EncodeToString(sig), nil
}

// ErrToken means a token is malformed, forged, expired or out of policy.
var ErrToken = errors.New("invalid box token")

// ParseToken verifies a token against the bundle's control keys and the key's
// project and TTL limits. Revocation is checked by the caller.
func ParseToken(tok string, b *Bundle, now time.Time) (Claims, error) {
	return ParseTokenWithExtensions(tok, b, nil, now)
}

// ParseTokenWithExtensions is ParseToken with optional control-plane-signed
// TTL extensions (token id → new expiry unix). Any extension is capped at
// now + the control key's MaxTTL so the control plane's trust bound is unchanged.
func ParseTokenWithExtensions(tok string, b *Bundle, ext map[string]int64, now time.Time) (Claims, error) {
	var c Claims
	rest, ok := strings.CutPrefix(tok, TokenPrefix)
	if !ok {
		return c, ErrToken
	}
	p64, s64, ok := strings.Cut(rest, ".")
	if !ok {
		return c, ErrToken
	}
	payload, err1 := b64url.DecodeString(p64)
	sig, err2 := b64url.DecodeString(s64)
	if err1 != nil || err2 != nil || json.Unmarshal(payload, &c) != nil {
		return c, ErrToken
	}
	msg := append([]byte(tokenDomain), payload...)
	for _, k := range b.ControlKeys {
		if len(k.PublicKey) != ed25519.PublicKeySize || !k.Allows(c.Project) || !ed25519.Verify(k.PublicKey, msg, sig) {
			continue
		}
		if c.Expires-c.IssuedAt > k.MaxTTL {
			return c, fmt.Errorf("%w: lifetime exceeds the control key's limit", ErrToken)
		}
		if c.IssuedAt > now.Add(5*time.Minute).Unix() {
			return c, fmt.Errorf("%w: issued in the future", ErrToken)
		}
		exp := c.Expires
		if e, ok := ext[c.ID]; ok && e > exp {
			if capExp := now.Unix() + k.MaxTTL; e > capExp {
				e = capExp
			}
			exp = e
		}
		if now.Unix() >= exp {
			return c, fmt.Errorf("%w: expired", ErrToken)
		}
		c.Expires = exp
		return c, nil
	}
	return c, ErrToken
}

// NewTokenID returns a random token id; it is safe to log and show.
func NewTokenID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "t_" + hex.EncodeToString(b[:])
}

// Placeholder returns the stand-in for a secret: "gw_ph_<NAME>", or
// "<prefix>gwph_<NAME>" when a CLI checks the key's format (sk_live_, trn-).
// Phase 1 (bouncer_mitm.common.make_placeholder) uses the same rule.
func Placeholder(name, prefix string) string {
	if prefix == "" {
		return "gw_ph_" + name
	}
	return prefix + "gwph_" + name
}

// MarkerRE finds any placeholder, known or not, for the stray alarm.
var MarkerRE = regexp.MustCompile(`(?:gw_ph_|gwph_)([A-Z][A-Z0-9_]*)`)

// NameRE is the allowed form of secret names.
var NameRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// SlugRE is the allowed form of project, box and node names.
var SlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// HostMatches reports whether host matches any pattern. "*.example.com" also
// covers example.com itself, as in Phase 1 (bouncer_mitm).
func HostMatches(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if base, ok := strings.CutPrefix(p, "*."); ok && (host == base || strings.HasSuffix(host, "."+base)) {
			return true
		}
	}
	return false
}

// Event is one audit record. It carries metadata only: never secret values,
// tokens, bodies or query strings.
type Event struct {
	TS        time.Time `json:"ts"`
	Node      string    `json:"node"`
	Project   string    `json:"project,omitempty"`
	Box       string    `json:"box,omitempty"`
	TokenID   string    `json:"token_id,omitempty"`
	Mode      string    `json:"mode"` // proxy | reverse | tunnel
	Kind      string    `json:"kind"` // swap pass tunnel auth stray leak canary denied error
	Host      string    `json:"host"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"` // without query, ≤200 chars
	Status    int       `json:"status,omitempty"`
	Bytes     int64     `json:"bytes,omitempty"`
	LatencyMS float64   `json:"latency_ms"`
	Secrets   []string  `json:"secrets,omitempty"`
	Stray     []string  `json:"stray,omitempty"`
	Note      string    `json:"note,omitempty"`
}

// Alarm reports whether the event should page someone.
func (e Event) Alarm() bool {
	return e.Kind == "canary" || e.Kind == "leak" || len(e.Stray) > 0
}
