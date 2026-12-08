// Package ctl implements gwctl, the admin CLI. It runs on the admin's laptop,
// holds the offline admin signing key, and is the only thing that can change
// the bundle: it fetches the current signed bundle (from the control plane or
// a local file), verifies it, edits it, bumps its version, signs it and
// pushes it back. Secret values are sealed to every enrolled node's public
// key here, so they never exist in plaintext outside this process and the
// nodes.
package ctl

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/thelaggingway/credgw/internal/ca"
	"github.com/thelaggingway/credgw/internal/gw"
)

// App is one gwctl invocation. Fields are injectable for tests.
type App struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	// ReadSecret reads a value without echo. Nil means stdin is not a
	// terminal, and the value is read as one line from Stdin.
	ReadSecret func(prompt string) (string, error)
	HTTP       *http.Client
	Now        func() time.Time

	cfgDir, cpURL, bundleFile, adminToken string
	admin                                 ed25519.PrivateKey
}

var errUsage = errors.New("usage")

// ErrNoBundle means no bundle has been created yet (run gwctl init).
var ErrNoBundle = errors.New("no bundle yet: run `gwctl init` first")

const usage = `gwctl: admin CLI for the credential gateway

Global flags (before the command):
  --config DIR    key and pin directory (env GW_CONFIG, default ~/.config/credgw)
  --cp URL        control plane URL (env GW_CP_URL); admin bearer from env GW_ADMIN_TOKEN
  --bundle FILE   offline mode: keep the signed bundle in FILE instead (env GW_BUNDLE_FILE)

Keys and bundle:
  admin keygen                         create the offline admin signing key, print its public key
  init                                 create an empty bundle (version 1)
  control add PUBKEY [--projects a,b|*] [--max-ttl 720h]   allow a control plane key to mint tokens
  control rm PUBKEY
  node add ID --pubkey B64 [--proxy-url URL] [--reverse-url URL]   enroll and pin a node's sealing key
  node rm ID
  status                               bundle version, nodes, secrets, projects

Secrets (the value is read from a hidden prompt, or one line of stdin; never printed):
  secret set NAME [--hosts h1,h2] [--prefix sk_live_] [--base-url URL] [--methods GET,POST] [--canary]
  secret rotate NAME                   new value, same policy
  secret rm NAME
  secret list

Projects:
  project add NAME | project rm NAME
  grant PROJECT NAME...  |  ungrant PROJECT NAME...

Box tokens and kill switches (control plane):
  token mint --project P --box B [--ttl 24h]   print the token once, with the box env block
  token list
  token revoke ID
  revoke box|project|secret VALUE      switch off (box is project/box)
  restore box|project|secret|token VALUE
  env --project P --token T            print the box env block for an existing token

CA:
  ca init --out DIR [--hosts h1,h2] [--name NAME]   name-constrained CA (hosts default to the bundle's)
`

func (a *App) env(k, def string) string {
	if v := a.Getenv(k); v != "" {
		return v
	}
	return def
}

func defaultDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "credgw")
	}
	return ".credgw"
}

// Run executes one command.
func (a *App) Run(args []string) error {
	if a.Getenv == nil {
		a.Getenv = os.Getenv
	}
	if a.HTTP == nil {
		a.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	fs := flag.NewFlagSet("gwctl", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprint(a.Stderr, usage) }
	fs.StringVar(&a.cfgDir, "config", a.env("GW_CONFIG", defaultDir()), "")
	fs.StringVar(&a.cpURL, "cp", a.env("GW_CP_URL", ""), "")
	fs.StringVar(&a.bundleFile, "bundle", a.env("GW_BUNDLE_FILE", ""), "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a.cpURL = strings.TrimSuffix(a.cpURL, "/")
	a.adminToken = a.Getenv("GW_ADMIN_TOKEN")
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return errUsage
	}
	cmd, rest := rest[0], rest[1:]
	if slices.Contains([]string{"admin", "control", "node", "secret", "project", "token", "ca"}, cmd) && len(rest) > 0 {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	switch cmd {
	case "admin keygen":
		return a.adminKeygen()
	case "init":
		return a.initBundle()
	case "control add", "control rm":
		return a.control(cmd == "control add", rest)
	case "node add":
		return a.nodeAdd(rest)
	case "node rm":
		return a.edit(func(b *gw.Bundle) error {
			if len(rest) != 1 || b.Node(rest[0]) == nil {
				return fmt.Errorf("node rm: unknown node")
			}
			b.Nodes = slices.DeleteFunc(b.Nodes, func(n gw.Node) bool { return n.ID == rest[0] })
			for i := range b.Secrets {
				delete(b.Secrets[i].Sealed, rest[0])
			}
			return nil
		})
	case "status", "secret list":
		return a.status()
	case "secret set", "secret rotate":
		return a.secretSet(rest, cmd == "secret rotate")
	case "secret rm":
		return a.edit(func(b *gw.Bundle) error {
			if len(rest) != 1 || b.Secret(rest[0]) == nil {
				return fmt.Errorf("secret rm: unknown secret")
			}
			b.Secrets = slices.DeleteFunc(b.Secrets, func(s gw.Secret) bool { return s.Name == rest[0] })
			for i := range b.Projects {
				b.Projects[i].Secrets = slices.DeleteFunc(b.Projects[i].Secrets, func(n string) bool { return n == rest[0] })
			}
			return nil
		})
	case "project add":
		return a.edit(func(b *gw.Bundle) error {
			if len(rest) != 1 || !gw.SlugRE.MatchString(rest[0]) || b.Project(rest[0]) != nil {
				return fmt.Errorf("project add: need one new name (lowercase letters, digits, . _ -)")
			}
			b.Projects = append(b.Projects, gw.Project{Name: rest[0], Secrets: []string{}})
			return nil
		})
	case "project rm":
		return a.edit(func(b *gw.Bundle) error {
			if len(rest) != 1 || b.Project(rest[0]) == nil {
				return fmt.Errorf("project rm: unknown project")
			}
			b.Projects = slices.DeleteFunc(b.Projects, func(p gw.Project) bool { return p.Name == rest[0] })
			return nil
		})
	case "grant", "ungrant":
		return a.grant(cmd == "grant", rest)
	case "token mint":
		return a.tokenMint(rest)
	case "token list":
		var recs []map[string]any
		if err := a.call("GET", "/v1/admin/tokens", nil, &recs); err != nil {
			return err
		}
		for _, r := range recs {
			fmt.Fprintf(a.Stdout, "%v\t%v/%v\texpires %v\n", r["id"], r["project"], r["box"], r["expires"])
		}
		return nil
	case "token revoke":
		if len(rest) != 1 {
			return errors.New("token revoke ID")
		}
		return a.revoke("token", rest[0], true)
	case "revoke", "restore":
		if len(rest) != 2 {
			return fmt.Errorf("%s box|project|secret|token VALUE", cmd)
		}
		return a.revoke(rest[0], rest[1], cmd == "revoke")
	case "env":
		return a.envCmd(rest)
	case "ca init":
		return a.caInit(rest)
	}
	fs.Usage()
	return fmt.Errorf("unknown command %q", cmd)
}

// --- admin key, pins, bundle I/O --------------------------------------------------------

func (a *App) adminKeygen() error {
	if err := os.MkdirAll(a.cfgDir, 0o700); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	path := filepath.Join(a.cfgDir, "admin.key")
	if err := gw.WriteKeyFile(path, priv.Seed()); err != nil {
		return fmt.Errorf("admin keygen: %w (refusing to overwrite an existing key)", err)
	}
	fmt.Fprintf(a.Stderr, "Wrote %s. Keep it offline and backed up; it is the root of trust.\n", path)
	fmt.Fprintln(a.Stdout, gw.B64.EncodeToString(pub))
	return nil
}

func (a *App) loadAdmin() error {
	if a.admin != nil {
		return nil
	}
	k, err := gw.ReadSigningKey(filepath.Join(a.cfgDir, "admin.key"))
	if err != nil {
		return fmt.Errorf("admin key: %w (run `gwctl admin keygen`)", err)
	}
	a.admin = k
	return nil
}

// pins records, on the admin's machine, each node's sealing key and the
// last bundle version this machine signed. A fetched bundle whose node keys
// differ, or whose version went backwards, is refused: a control plane
// cannot slip in its own key or replay an old bundle for gwctl to build on.
type pins struct {
	Version int64             `json:"version"`
	Nodes   map[string]string `json:"nodes"`
}

func (a *App) pinsPath() string { return filepath.Join(a.cfgDir, "pins.json") }

func (a *App) readPins() pins {
	p := pins{Nodes: map[string]string{}}
	if data, err := os.ReadFile(a.pinsPath()); err == nil {
		json.Unmarshal(data, &p)
	}
	if p.Nodes == nil {
		p.Nodes = map[string]string{}
	}
	return p
}

func (a *App) writePins(p pins) error {
	data, _ := json.MarshalIndent(p, "", " ")
	return os.WriteFile(a.pinsPath(), data, 0o600)
}

func (a *App) fetch() (*gw.Signed, error) {
	var s gw.Signed
	if a.bundleFile != "" {
		data, err := os.ReadFile(a.bundleFile)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoBundle
		} else if err != nil {
			return nil, err
		}
		return &s, json.Unmarshal(data, &s)
	}
	err := a.call("GET", "/v1/admin/bundle", nil, &s)
	var he *httpError
	if errors.As(err, &he) && he.status == http.StatusNotFound {
		return nil, ErrNoBundle
	}
	return &s, err
}

func (a *App) load() (*gw.Bundle, error) {
	if err := a.loadAdmin(); err != nil {
		return nil, err
	}
	signed, err := a.fetch()
	if err != nil {
		return nil, err
	}
	b, err := gw.OpenBundle(signed, a.admin.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	p := a.readPins()
	if b.Version < p.Version {
		return nil, fmt.Errorf("bundle v%d is older than v%d, the last one signed here: refusing a rollback", b.Version, p.Version)
	}
	for _, n := range b.Nodes {
		pin, ok := p.Nodes[n.ID]
		if !ok {
			fmt.Fprintf(a.Stderr, "warning: node %s was not pinned on this machine; pinning %s\n", n.ID, gw.B64.EncodeToString(n.PublicKey))
			continue
		}
		if pin != gw.B64.EncodeToString(n.PublicKey) {
			return nil, fmt.Errorf("node %s's key in the bundle differs from the pinned key: refusing", n.ID)
		}
	}
	return b, nil
}

func (a *App) save(b *gw.Bundle) error {
	b.Version++
	b.IssuedAt = a.Now().UTC()
	signed, err := gw.SignBundle(a.admin, b)
	if err != nil {
		return err
	}
	if a.bundleFile != "" {
		data, _ := json.MarshalIndent(signed, "", " ")
		if err := os.WriteFile(a.bundleFile, data, 0o600); err != nil {
			return err
		}
	} else if err := a.call("PUT", "/v1/admin/bundle", signed, nil); err != nil {
		return err
	}
	p := pins{Version: b.Version, Nodes: map[string]string{}}
	for _, n := range b.Nodes {
		p.Nodes[n.ID] = gw.B64.EncodeToString(n.PublicKey)
	}
	if err := a.writePins(p); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Signed and published bundle v%d.\n", b.Version)
	return nil
}

// edit loads, changes and saves the bundle.
func (a *App) edit(f func(*gw.Bundle) error) error {
	b, err := a.load()
	if err != nil {
		return err
	}
	if err := f(b); err != nil {
		return err
	}
	return a.save(b)
}

func (a *App) initBundle() error {
	if err := a.loadAdmin(); err != nil {
		return err
	}
	if _, err := a.fetch(); !errors.Is(err, ErrNoBundle) {
		if err == nil {
			return errors.New("init: a bundle already exists")
		}
		return err
	}
	return a.save(&gw.Bundle{Nodes: []gw.Node{}, ControlKeys: []gw.ControlKey{}, Secrets: []gw.Secret{}, Projects: []gw.Project{}})
}

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return fmt.Sprintf("control plane: %d %s", e.status, e.msg) }

// call talks to the control plane's admin API.
func (a *App) call(method, path string, in, out any) error {
	if a.cpURL == "" {
		return errors.New("this needs the control plane: pass --cp URL or set GW_CP_URL")
	}
	var body io.Reader
	if in != nil {
		data, _ := json.Marshal(in)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, a.cpURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.adminToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.adminToken)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return &httpError{resp.StatusCode, strings.TrimSpace(string(msg))}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// --- commands -----------------------------------------------------------------------------

// flags parses "NAME [flags]" (Go's flag package stops at the first non-flag).
func flags(name string, args []string, def func(*flag.FlagSet)) (*flag.FlagSet, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	def(fs)
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = append(pos, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return fs, append(pos, fs.Args()...), nil
}

func split(s string) []string {
	var out []string
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		out = append(out, x)
	}
	return out
}

func (a *App) control(add bool, args []string) error {
	var projects string
	var maxTTL time.Duration
	_, pos, err := flags("control", args, func(fs *flag.FlagSet) {
		fs.StringVar(&projects, "projects", "*", "")
		fs.DurationVar(&maxTTL, "max-ttl", 30*24*time.Hour, "")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("control add|rm PUBKEY")
	}
	pub, err := gw.DecodeKey(pos[0], ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	return a.edit(func(b *gw.Bundle) error {
		b.ControlKeys = slices.DeleteFunc(b.ControlKeys, func(k gw.ControlKey) bool { return k.PublicKey.Equal(ed25519.PublicKey(pub)) })
		if add {
			b.ControlKeys = append(b.ControlKeys, gw.ControlKey{PublicKey: pub, Projects: split(projects), MaxTTL: int64(maxTTL.Seconds())})
		}
		return nil
	})
}

func (a *App) nodeAdd(args []string) error {
	var pubkey, proxyURL, reverseURL string
	_, pos, err := flags("node add", args, func(fs *flag.FlagSet) {
		fs.StringVar(&pubkey, "pubkey", "", "")
		fs.StringVar(&proxyURL, "proxy-url", "", "")
		fs.StringVar(&reverseURL, "reverse-url", "", "")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 || !gw.SlugRE.MatchString(pos[0]) {
		return errors.New("node add ID --pubkey B64 (from `gwd keygen` on the node, copied over SSH)")
	}
	pub, err := gw.DecodeKey(pubkey, 32)
	if err != nil {
		return fmt.Errorf("--pubkey: %w", err)
	}
	id := pos[0]
	// Pin first: from now on this machine refuses any other key for id.
	p := a.readPins()
	if old, ok := p.Nodes[id]; ok && old != gw.B64.EncodeToString(pub) {
		return fmt.Errorf("node %s is pinned to a different key; `gwctl node rm %s` first", id, id)
	}
	var missing []string
	err = a.edit(func(b *gw.Bundle) error {
		b.Nodes = slices.DeleteFunc(b.Nodes, func(n gw.Node) bool { return n.ID == id })
		b.Nodes = append(b.Nodes, gw.Node{ID: id, PublicKey: pub, ProxyURL: proxyURL, ReverseURL: reverseURL})
		for _, s := range b.Secrets {
			if _, ok := s.Sealed[id]; !ok {
				missing = append(missing, s.Name)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		// gwctl never holds values between runs, so it cannot reseal old secrets.
		fmt.Fprintf(a.Stderr, "Node %s cannot use these until you run `gwctl secret rotate NAME` for each: %s\n",
			id, strings.Join(missing, " "))
	}
	if a.cpURL != "" {
		var out struct{ Token string }
		if err := a.call("POST", "/v1/admin/nodes", map[string]string{"id": id}, &out); err != nil {
			return fmt.Errorf("node API token: %w", err)
		}
		fmt.Fprintf(a.Stderr, "Node API token for %s (shown once; put it in the node's node-token credential):\n", id)
		fmt.Fprintln(a.Stdout, out.Token)
	}
	return nil
}

// Known holds default policies for common, publicly documented APIs, so
// `gwctl secret set GH_TOKEN` needs no flags. Anything else needs --hosts.
var Known = map[string]gw.Secret{
	"GH_TOKEN":          {Hosts: []string{"api.github.com", "github.com", "uploads.github.com"}, BaseURL: "https://github.com"},
	"HF_TOKEN":          {Hosts: []string{"huggingface.co"}, BaseURL: "https://huggingface.co"},
	"ANTHROPIC_API_KEY": {Hosts: []string{"api.anthropic.com"}, BaseURL: "https://api.anthropic.com"},
	"OPENAI_API_KEY":    {Hosts: []string{"api.openai.com"}, BaseURL: "https://api.openai.com"},
	"STRIPE_API_KEY":    {Hosts: []string{"api.stripe.com"}, Prefix: "sk_live_"},
}

func (a *App) secretSet(args []string, rotate bool) error {
	var hosts, prefix, baseURL, methods string
	var canary bool
	fs, pos, err := flags("secret set", args, func(fs *flag.FlagSet) {
		fs.StringVar(&hosts, "hosts", "", "")
		fs.StringVar(&prefix, "prefix", "", "")
		fs.StringVar(&baseURL, "base-url", "", "")
		fs.StringVar(&methods, "methods", "", "")
		fs.BoolVar(&canary, "canary", false, "")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 || !gw.NameRE.MatchString(pos[0]) {
		return errors.New("secret set NAME: capital letters, digits and _")
	}
	name := pos[0]
	b, err := a.load()
	if err != nil {
		return err
	}
	if len(b.Nodes) == 0 {
		return errors.New("no nodes enrolled: `gwctl node add` first, so the value can be sealed")
	}
	sec := gw.Secret{Name: name}
	if old := b.Secret(name); old != nil {
		sec = *old
	} else if rotate {
		return fmt.Errorf("secret rotate: %s does not exist", name)
	} else if k, ok := Known[name]; ok {
		sec.Hosts, sec.Prefix, sec.BaseURL = k.Hosts, k.Prefix, k.BaseURL
	}
	if !rotate {
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if set["hosts"] {
			sec.Hosts = split(hosts)
		}
		if set["prefix"] {
			sec.Prefix = prefix
		}
		if set["base-url"] {
			sec.BaseURL = baseURL
		}
		if set["methods"] {
			sec.Methods = split(strings.ToUpper(methods))
		}
		if set["canary"] {
			sec.Canary = canary
		}
	}
	if len(sec.Hosts) == 0 {
		return fmt.Errorf("%s: --hosts is required (where may the real value be sent?)", name)
	}
	value, err := a.readValue(name)
	if err != nil {
		return err
	}
	sec.Sealed = map[string][]byte{}
	for _, n := range b.Nodes {
		var pub [32]byte
		copy(pub[:], n.PublicKey)
		if sec.Sealed[n.ID], err = gw.Seal([]byte(value), &pub); err != nil {
			return err
		}
	}
	value = ""
	sec.Version++
	sec.Updated = a.Now().UTC()
	b.Secrets = slices.DeleteFunc(b.Secrets, func(s gw.Secret) bool { return s.Name == name })
	b.Secrets = append(b.Secrets, sec)
	slices.SortFunc(b.Secrets, func(x, y gw.Secret) int { return strings.Compare(x.Name, y.Name) })
	if err := a.save(b); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "%s v%d sealed to %d node(s). Boxes keep the placeholder %s.\n",
		name, sec.Version, len(b.Nodes), sec.Placeholder())
	return nil
}

// readValue reads one secret value. It is never echoed or printed back;
// only its length and last four characters are shown, as the old panel did.
func (a *App) readValue(name string) (string, error) {
	var v string
	var err error
	if a.ReadSecret != nil {
		v, err = a.ReadSecret(fmt.Sprintf("Paste %s and press Enter (nothing shows): ", name))
	} else {
		v, err = bufio.NewReader(a.Stdin).ReadString('\n')
		if errors.Is(err, io.EOF) && v != "" {
			err = nil
		}
	}
	if err != nil {
		return "", fmt.Errorf("reading the value: %w", err)
	}
	v = strings.TrimSpace(v)
	switch {
	case len(v) < 8:
		return "", errors.New("that value is too short to be a key; nothing saved")
	case strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) >= 0:
		return "", errors.New("the value contains spaces or hidden characters; nothing saved")
	case gw.MarkerRE.MatchString(v) || strings.HasPrefix(v, gw.TokenPrefix):
		return "", errors.New("that is a placeholder or box token, not the real key; nothing saved")
	}
	fmt.Fprintf(a.Stderr, "Got …%s, %d characters.\n", v[len(v)-4:], len(v))
	return v, nil
}

func (a *App) grant(on bool, args []string) error {
	if len(args) < 2 {
		return errors.New("grant|ungrant PROJECT NAME...")
	}
	return a.edit(func(b *gw.Bundle) error {
		p := b.Project(args[0])
		if p == nil {
			return fmt.Errorf("unknown project %q", args[0])
		}
		for _, name := range args[1:] {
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
	})
}

func (a *App) status() error {
	b, err := a.load()
	if err != nil {
		return err
	}
	w := a.Stdout
	fmt.Fprintf(w, "bundle v%d, signed %s\n\nnodes:\n", b.Version, b.IssuedAt.Format(time.RFC3339))
	for _, n := range b.Nodes {
		fmt.Fprintf(w, "  %-16s %s  %s %s\n", n.ID, gw.B64.EncodeToString(n.PublicKey), n.ProxyURL, n.ReverseURL)
	}
	fmt.Fprintln(w, "\ncontrol keys:")
	for _, k := range b.ControlKeys {
		fmt.Fprintf(w, "  %s  projects=%s max_ttl=%s\n", gw.B64.EncodeToString(k.PublicKey),
			strings.Join(k.Projects, ","), time.Duration(k.MaxTTL)*time.Second)
	}
	fmt.Fprintln(w, "\nsecrets:")
	for _, s := range b.Secrets {
		var missing []string
		for _, n := range b.Nodes {
			if _, ok := s.Sealed[n.ID]; !ok {
				missing = append(missing, n.ID)
			}
		}
		flagsTxt := ""
		if s.Canary {
			flagsTxt += " CANARY"
		}
		if len(missing) > 0 {
			flagsTxt += " not-sealed-to=" + strings.Join(missing, ",")
		}
		fmt.Fprintf(w, "  %-24s v%-3d %-34s → %s%s\n", s.Name, s.Version, s.Placeholder(), strings.Join(s.Hosts, ","), flagsTxt)
	}
	fmt.Fprintln(w, "\nprojects:")
	for _, p := range b.Projects {
		fmt.Fprintf(w, "  %-12s %s\n", p.Name, strings.Join(p.Secrets, " "))
	}
	return nil
}

func (a *App) tokenMint(args []string) error {
	var project, box string
	var ttl time.Duration
	_, _, err := flags("token mint", args, func(fs *flag.FlagSet) {
		fs.StringVar(&project, "project", "", "")
		fs.StringVar(&box, "box", "", "")
		fs.DurationVar(&ttl, "ttl", 24*time.Hour, "")
	})
	if err != nil {
		return err
	}
	var out struct {
		Token  string `json:"token"`
		Record struct {
			ID string `json:"id"`
		} `json:"record"`
	}
	if err := a.call("POST", "/v1/admin/tokens", map[string]any{"project": project, "box": box, "ttl_seconds": int64(ttl.Seconds())}, &out); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Minted %s for %s/%s, valid %s. The token is shown once; revoke with `gwctl token revoke %s`.\n",
		out.Record.ID, project, box, ttl, out.Record.ID)
	return a.printEnv(project, out.Token)
}

func (a *App) envCmd(args []string) error {
	var project, token string
	_, _, err := flags("env", args, func(fs *flag.FlagSet) {
		fs.StringVar(&project, "project", "", "")
		fs.StringVar(&token, "token", "", "")
	})
	if err != nil {
		return err
	}
	return a.printEnv(project, token)
}

// printEnv writes the box env block: the gateway's addresses and token for
// gw-env, and one placeholder per secret the project may use.
func (a *App) printEnv(project, token string) error {
	var signed gw.Signed
	if err := func() error {
		s, err := a.fetch()
		if err == nil {
			signed = *s
		}
		return err
	}(); err != nil {
		return err
	}
	// The env block holds no secrets, so the bundle is decoded without
	// requiring the admin key (automation that mints tokens may not have it).
	var b gw.Bundle
	if err := json.Unmarshal(signed.Payload, &b); err != nil {
		return err
	}
	p := b.Project(project)
	if p == nil {
		return fmt.Errorf("unknown project %q", project)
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
	w := a.Stdout
	fmt.Fprintf(w, "# credgw box env for project %s. Placeholders only; the gateway swaps in real values.\n", project)
	fmt.Fprintf(w, "GW_PROJECT=%s\nGW_TOKEN=%s\n", project, token)
	fmt.Fprintf(w, "GW_PROXY_NODES=%q\nGW_REVERSE_NODES=%q\n", strings.Join(proxies, " "), strings.Join(reverses, " "))
	fmt.Fprintln(w, "GW_CA_FILE=/etc/credgw/gateway-ca.pem")
	for _, name := range p.Secrets {
		if s := b.Secret(name); s != nil && !s.Canary {
			fmt.Fprintf(w, "%s=%s\n", name, s.Placeholder())
		}
	}
	return nil
}

func (a *App) revoke(kind, value string, on bool) error {
	path := "/v1/admin/restore"
	if on {
		path = "/v1/admin/revoke"
	}
	if err := a.call("POST", path, map[string]string{"kind": kind, "value": value}, nil); err != nil {
		return err
	}
	verb := "restored"
	if on {
		verb = "revoked; nodes drop it within a second"
	}
	fmt.Fprintf(a.Stderr, "%s %s %s.\n", kind, value, verb)
	return nil
}

func (a *App) caInit(args []string) error {
	var out, hosts, name string
	_, _, err := flags("ca init", args, func(fs *flag.FlagSet) {
		fs.StringVar(&out, "out", "", "")
		fs.StringVar(&hosts, "hosts", "", "")
		fs.StringVar(&name, "name", "credgw gateway CA", "")
	})
	if err != nil {
		return err
	}
	if out == "" {
		return errors.New("ca init --out DIR")
	}
	hl := split(hosts)
	if len(hl) == 0 {
		b, err := a.load()
		if err != nil {
			return fmt.Errorf("no --hosts, and the bundle could not be read: %w", err)
		}
		for _, s := range b.Secrets {
			if !s.Canary {
				hl = append(hl, s.Hosts...)
			}
		}
	}
	certPEM, keyPEM, err := ca.NewRoot(name, hl)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	keyPath := filepath.Join(out, "ca.key")
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("ca init: %w (refusing to overwrite an existing CA key)", err)
	}
	f.Write(keyPEM)
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "ca.pem"), certPEM, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Wrote %s (install on boxes as /etc/credgw/gateway-ca.pem) and %s (node credential only).\n"+
		"Permitted names: %s\n", filepath.Join(out, "ca.pem"), keyPath, strings.Join(ca.PermittedDomains(hl), ", "))
	return nil
}
