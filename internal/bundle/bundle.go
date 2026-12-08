// Package bundle holds the edits an admin makes to a bundle (secrets,
// projects, grants) and the box env block. gwctl and gwcp's opt-in web
// admin share it, so both produce identical bundles. Callers sign and
// publish the result; nothing here holds keys.
package bundle

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// Policy is how a secret may be used. Nil fields keep the current value.
type Policy struct {
	Hosts   []string
	Prefix  *string
	BaseURL *string
	Methods []string
	Canary  *bool
}

// Known holds default policies for common, publicly documented APIs, so a
// new secret with one of these names needs no hosts.
var Known = map[string]gw.Secret{
	"GH_TOKEN":          {Hosts: []string{"api.github.com", "github.com", "uploads.github.com"}, BaseURL: "https://github.com"},
	"HF_TOKEN":          {Hosts: []string{"huggingface.co"}, BaseURL: "https://huggingface.co"},
	"ANTHROPIC_API_KEY": {Hosts: []string{"api.anthropic.com"}, BaseURL: "https://api.anthropic.com"},
	"OPENAI_API_KEY":    {Hosts: []string{"api.openai.com"}, BaseURL: "https://api.openai.com"},
	"STRIPE_API_KEY":    {Hosts: []string{"api.stripe.com"}, Prefix: "sk_live_"},
}

// CheckValue rejects values that cannot be a real key: too short, holding
// whitespace or control characters, or a placeholder or box token pasted by
// mistake.
func CheckValue(v string) error {
	switch {
	case len(v) < 8:
		return errors.New("that value is too short to be a key")
	case strings.IndexFunc(v, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0:
		return errors.New("the value contains spaces or hidden characters")
	case gw.MarkerRE.MatchString(v) || strings.HasPrefix(v, gw.TokenPrefix):
		return errors.New("that is a placeholder or box token, not the real key")
	}
	return nil
}

// SetSecret adds a secret or replaces its value (rotation), sealing value to
// every enrolled node. With rotateOnly it refuses an unknown name and ignores
// the policy. The placeholder never changes unless the prefix does.
func SetSecret(b *gw.Bundle, name, value string, pol Policy, rotateOnly bool, now time.Time) (*gw.Secret, error) {
	if !gw.NameRE.MatchString(name) {
		return nil, errors.New("secret names use capital letters, digits and _, starting with a letter")
	}
	if len(b.Nodes) == 0 {
		return nil, errors.New("no nodes enrolled, so the value cannot be sealed: enroll a node first")
	}
	if err := CheckValue(value); err != nil {
		return nil, err
	}
	sec := gw.Secret{Name: name}
	if old := b.Secret(name); old != nil {
		sec = *old
	} else if rotateOnly {
		return nil, fmt.Errorf("%s does not exist", name)
	} else if k, ok := Known[name]; ok {
		sec.Hosts, sec.Prefix, sec.BaseURL = k.Hosts, k.Prefix, k.BaseURL
	}
	if !rotateOnly {
		if pol.Hosts != nil {
			sec.Hosts = pol.Hosts
		}
		if pol.Prefix != nil {
			sec.Prefix = *pol.Prefix
		}
		if pol.BaseURL != nil {
			sec.BaseURL = *pol.BaseURL
		}
		if pol.Methods != nil {
			sec.Methods = pol.Methods
		}
		if pol.Canary != nil {
			sec.Canary = *pol.Canary
		}
	}
	if err := checkPolicy(sec); err != nil {
		return nil, err
	}
	sec.Sealed = map[string][]byte{}
	for _, n := range b.Nodes {
		var pub [32]byte
		copy(pub[:], n.PublicKey)
		sealed, err := gw.Seal([]byte(value), &pub)
		if err != nil {
			return nil, err
		}
		sec.Sealed[n.ID] = sealed
	}
	sec.Version++
	sec.Updated = now.UTC()
	b.Secrets = slices.DeleteFunc(b.Secrets, func(s gw.Secret) bool { return s.Name == name })
	b.Secrets = append(b.Secrets, sec)
	slices.SortFunc(b.Secrets, func(x, y gw.Secret) int { return strings.Compare(x.Name, y.Name) })
	return b.Secret(name), nil
}

// UpdateSecretPolicy updates a secret's routing/injection policy (hosts, base URL,
// prefix, methods, canary) without touching its sealed ciphertext or requiring the
// plaintext value to be re-entered.
func UpdateSecretPolicy(b *gw.Bundle, name string, pol Policy) (*gw.Secret, error) {
	existing := b.Secret(name)
	if existing == nil {
		return nil, fmt.Errorf("unknown secret %q", name)
	}
	sec := *existing
	sec.Hosts = pol.Hosts
	if pol.Prefix != nil {
		sec.Prefix = *pol.Prefix
	}
	if pol.BaseURL != nil {
		sec.BaseURL = *pol.BaseURL
	}
	if pol.Methods != nil {
		sec.Methods = pol.Methods
	}
	if pol.Canary != nil {
		sec.Canary = *pol.Canary
	}
	if err := checkPolicy(sec); err != nil {
		return nil, err
	}
	b.Secrets = slices.DeleteFunc(b.Secrets, func(s gw.Secret) bool { return s.Name == name })
	b.Secrets = append(b.Secrets, sec)
	slices.SortFunc(b.Secrets, func(x, y gw.Secret) int { return strings.Compare(x.Name, y.Name) })
	return b.Secret(name), nil
}

func checkPolicy(s gw.Secret) error {
	if len(s.Hosts) == 0 {
		return fmt.Errorf("%s: hosts are required (where may the real value be sent?)", s.Name)
	}
	for _, h := range s.Hosts {
		if !hostRE(h) {
			return fmt.Errorf("%q is not a host name (use api.example.com or *.example.com)", h)
		}
	}
	if s.Prefix != "" && strings.ContainsAny(s.Prefix, " \t:/") {
		return errors.New("prefix may not contain spaces, ':' or '/'")
	}
	if s.BaseURL != "" && !strings.HasPrefix(s.BaseURL, "https://") {
		return errors.New("base URL must start with https://")
	}
	for _, m := range s.Methods {
		if m == "" || strings.ToUpper(m) != m || strings.ContainsAny(m, " /") {
			return fmt.Errorf("%q is not an HTTP method", m)
		}
	}
	return nil
}

func hostRE(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// DeleteSecret removes a secret and every grant of it.
func DeleteSecret(b *gw.Bundle, name string) error {
	if b.Secret(name) == nil {
		return fmt.Errorf("unknown secret %q", name)
	}
	b.Secrets = slices.DeleteFunc(b.Secrets, func(s gw.Secret) bool { return s.Name == name })
	for i := range b.Projects {
		b.Projects[i].Secrets = slices.DeleteFunc(b.Projects[i].Secrets, func(n string) bool { return n == name })
	}
	return nil
}

// AddProject creates a project, optionally with the grants of another (clone).
func AddProject(b *gw.Bundle, name, cloneFrom string) error {
	if !gw.SlugRE.MatchString(name) {
		return errors.New("project names use lowercase letters, digits, '.', '_' and '-'")
	}
	if b.Project(name) != nil {
		return fmt.Errorf("project %q already exists", name)
	}
	grants := []string{}
	if cloneFrom != "" {
		src := b.Project(cloneFrom)
		if src == nil {
			return fmt.Errorf("unknown project %q", cloneFrom)
		}
		grants = slices.Clone(src.Secrets)
	}
	b.Projects = append(b.Projects, gw.Project{Name: name, Secrets: grants})
	slices.SortFunc(b.Projects, func(x, y gw.Project) int { return strings.Compare(x.Name, y.Name) })
	return nil
}

// DeleteProject removes a project. Its tokens stop working at once, since
// nodes refuse tokens for projects the bundle no longer has.
func DeleteProject(b *gw.Bundle, name string) error {
	if b.Project(name) == nil {
		return fmt.Errorf("unknown project %q", name)
	}
	b.Projects = slices.DeleteFunc(b.Projects, func(p gw.Project) bool { return p.Name == name })
	return nil
}

// Grant gives (on) or takes away (!on) secrets from a project.
func Grant(b *gw.Bundle, project string, on bool, names ...string) error {
	p := b.Project(project)
	if p == nil {
		return fmt.Errorf("unknown project %q", project)
	}
	for _, name := range names {
		if on && b.Secret(name) == nil {
			return fmt.Errorf("unknown secret %q", name)
		}
		p.Secrets = slices.DeleteFunc(p.Secrets, func(n string) bool { return n == name })
		if on {
			p.Secrets = append(p.Secrets, name)
		}
	}
	slices.Sort(p.Secrets)
	return nil
}

// SetGrants replaces a project's grants with exactly names.
func SetGrants(b *gw.Bundle, project string, names []string) error {
	p := b.Project(project)
	if p == nil {
		return fmt.Errorf("unknown project %q", project)
	}
	for _, n := range names {
		if b.Secret(n) == nil {
			return fmt.Errorf("unknown secret %q", n)
		}
	}
	p.Secrets = slices.Compact(slices.Sorted(slices.Values(names)))
	if p.Secrets == nil {
		p.Secrets = []string{}
	}
	return nil
}

// EnvBlock is the box env for a token: the gateway addresses, the token and
// one placeholder per (non-canary) secret granted to the project.
func EnvBlock(b *gw.Bundle, project, token string) (string, error) {
	p := b.Project(project)
	if p == nil {
		return "", fmt.Errorf("unknown project %q", project)
	}
	var proxies, reverses []string
	for _, n := range b.Nodes {
		if n.ProxyURL != "" {
			proxies = append(proxies, n.ProxyURL)
		}
		if n.ReverseURL != "" {
			reverses = append(reverses, n.ReverseURL)
		}
	}
	var w strings.Builder
	fmt.Fprintf(&w, "# bouncer box env for project %s. Placeholders only; the gateway swaps in real values.\n", project)
	fmt.Fprintf(&w, "GW_PROJECT=%s\nGW_TOKEN=%s\n", project, token)
	fmt.Fprintf(&w, "GW_PROXY_NODES=%q\nGW_REVERSE_NODES=%q\n", strings.Join(proxies, " "), strings.Join(reverses, " "))
	fmt.Fprintln(&w, "GW_CA_FILE=/etc/bouncer/gateway-ca.pem")
	for _, name := range p.Secrets {
		if s := b.Secret(name); s != nil && !s.Canary {
			fmt.Fprintf(&w, "%s=%s\n", name, s.Placeholder())
		}
	}
	return w.String(), nil
}
