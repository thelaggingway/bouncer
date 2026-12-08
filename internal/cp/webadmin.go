package cp

// The opt-in web admin. When gwcp is started with the admin signing key
// (--admin-key), it can edit the bundle itself: add, rotate and delete
// secrets, create, clone and delete projects, grant secrets to projects,
// and mint tokens, all from the dashboard. Without the key none of these
// routes exist (404) and gwcp holds ciphertext only, as before.
//
// The tradeoff: in this mode a compromise of the gwcp host is a compromise of
// the root of trust. Whoever holds the admin key can sign a bundle that sends
// a secret to a host they control. Use it only on a single-owner host with no
// untrusted workloads, reachable only over a private network.
//
// Secret values arrive in a POST, are sealed to every enrolled node at once
// and dropped. They are never stored, logged, echoed or rendered back.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/thelaggingway/credgw/internal/bundle"
	"github.com/thelaggingway/credgw/internal/gw"
)

// WebAdmin reports whether the web admin is enabled.
func (s *Server) WebAdmin() bool { return s.cfg.AdminSigningKey != nil }

func (s *Server) adminRoutes(mux *http.ServeMux) {
	if !s.WebAdmin() {
		return // routes absent: 404
	}
	mux.HandleFunc("GET /admin", s.admin(s.adminPage))
	mux.HandleFunc("POST /admin/{action}", s.admin(s.adminAction))
}

// Edit applies f to a copy of the current bundle, bumps its version, signs
// it with the admin key and stores it, all under the store lock, so two
// edits can never be built on the same version.
func (s *Server) Edit(f func(*gw.Bundle) error) error {
	if !s.WebAdmin() {
		return errors.New("web admin is not enabled")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var b gw.Bundle
	if s.st.Bundle != nil {
		cur, err := gw.OpenBundle(s.st.Bundle, s.cfg.AdminKey) // re-verify what we build on
		if err != nil {
			return err
		}
		b = *cur
	}
	if err := f(&b); err != nil {
		return err
	}
	b.Version++
	b.IssuedAt = time.Now().UTC()
	signed, err := gw.SignBundle(s.cfg.AdminSigningKey, &b)
	if err != nil {
		return err
	}
	if _, err := gw.OpenBundle(signed, s.cfg.AdminKey); err != nil {
		return fmt.Errorf("admin key does not match --admin-pub: %w", err)
	}
	s.st.Bundle, s.bundle = signed, &b
	return s.save()
}

// csrfToken is tied to the signed-in identity and keyed by a per-process
// secret, so a page from another origin cannot forge one.
func (s *Server) csrfToken(id string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil))
}

// sameOrigin requires browser evidence that a POST came from this site:
// Sec-Fetch-Site same-origin, or an Origin header naming this host.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return true
	case "":
		o, err := url.Parse(r.Header.Get("Origin"))
		return err == nil && o.Host != "" && o.Host == r.Host
	}
	return false
}

func (s *Server) adminAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	// The bearer token is for automation; browser sessions need both checks.
	if who(r) != "admin-token" && (!sameOrigin(r) ||
		!hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(s.csrfToken(who(r))))) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return
	}
	f := r.PostFormValue
	action := r.PathValue("action")
	var msg string
	var err error
	switch action {
	case "secret":
		name := strings.TrimSpace(f("name"))
		value := strings.TrimSpace(f("value"))
		r.PostForm.Del("value")
		pol := bundle.Policy{Hosts: fields(strings.ToLower(f("hosts"))), Methods: fields(strings.ToUpper(f("methods")))}
		prefix, base, canary := strings.TrimSpace(f("prefix")), strings.TrimSpace(f("base_url")), f("canary") == "on"
		pol.Prefix, pol.BaseURL, pol.Canary = &prefix, &base, &canary
		if pol.Methods == nil {
			pol.Methods = []string{}
		}
		rotate := f("mode") == "rotate"
		var sec *gw.Secret
		err = s.Edit(func(b *gw.Bundle) error {
			if !rotate && b.Secret(name) == nil && pol.Hosts == nil {
				pol.Hosts = bundle.Known[name].Hosts
			}
			var e error
			sec, e = bundle.SetSecret(b, name, value, pol, rotate, time.Now())
			return e
		})
		value = ""
		if err == nil {
			verb := "saved"
			if sec.Version > 1 {
				verb = "rotated"
			}
			msg = fmt.Sprintf("%s %s (v%d). Boxes keep the placeholder %s.", name, verb, sec.Version, sec.Placeholder())
			s.cfg.Log.Info("secret set via web admin", "secret", name, "version", sec.Version, "by", who(r))
		}
	case "secret-delete":
		name := f("name")
		err = s.Edit(func(b *gw.Bundle) error { return bundle.DeleteSecret(b, name) })
		msg = name + " deleted."
	case "project":
		name := strings.TrimSpace(f("name"))
		err = s.Edit(func(b *gw.Bundle) error { return bundle.AddProject(b, name, f("clone")) })
		msg = "Folder " + name + " created."
		if f("clone") != "" {
			msg = fmt.Sprintf("Folder %s created with %s's grants.", name, f("clone"))
		}
	case "project-delete":
		name := f("name")
		err = s.Edit(func(b *gw.Bundle) error { return bundle.DeleteProject(b, name) })
		msg = "Folder " + name + " deleted; its tokens stop working."
	case "grants":
		project := f("project")
		err = s.Edit(func(b *gw.Bundle) error { return bundle.SetGrants(b, project, r.PostForm["secret"]) })
		msg = "Grants for " + project + " saved."
	case "init":
		// First bundle, trusting this server's control key for every
		// project. Nodes are still enrolled with gwctl (their keys are
		// pinned from the node over SSH, not typed into a browser).
		pub := s.cfg.ControlKey.Public().(ed25519.PublicKey)
		err = s.Edit(func(b *gw.Bundle) error {
			if b.Version != 0 {
				return errors.New("a bundle already exists")
			}
			b.Nodes, b.Secrets, b.Projects = []gw.Node{}, []gw.Secret{}, []gw.Project{}
			b.ControlKeys = []gw.ControlKey{{PublicKey: pub, Projects: []string{"*"}, MaxTTL: int64((30 * 24 * time.Hour).Seconds())}}
			return nil
		})
		msg = "Bundle created. Enroll nodes with gwctl node add, then add secrets here."
	case "mint":
		s.mintPage(w, r)
		return
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		msg = "Failed: " + err.Error()
	} else if action != "secret" {
		s.cfg.Log.Info("bundle edited via web admin", "action", action, "by", who(r))
	}
	http.Redirect(w, r, "/admin?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func fields(v string) []string {
	out := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(out) == 0 {
		return nil
	}
	return out
}

// mintPage mints a token and shows it with its env block, once. The page is
// never cached and the token is not stored anywhere.
func (s *Server) mintPage(w http.ResponseWriter, r *http.Request) {
	project, box := r.PostFormValue("project"), strings.TrimSpace(r.PostFormValue("box"))
	ttl, err := time.ParseDuration(r.PostFormValue("ttl"))
	if err != nil {
		http.Redirect(w, r, "/admin?msg="+url.QueryEscape("Failed: TTL looks like 24h or 30m"), http.StatusSeeOther)
		return
	}
	tok, rec, err := s.Mint(MintRequest{Project: project, Box: box, TTLSeconds: int64(ttl.Seconds())}, who(r))
	if err != nil {
		http.Redirect(w, r, "/admin?msg="+url.QueryEscape("Failed: "+err.Error()), http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	env, err := bundle.EnvBlock(s.bundle, project, tok)
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.cfg.Log.Info("token minted via web admin", "id", rec.ID, "project", project, "box", box, "by", who(r))
	setPageHeaders(w)
	adminTmpl.ExecuteTemplate(w, "minted", map[string]any{"Rec": rec, "Env": env, "Who": who(r)})
}

func setPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
}

type secretRow struct {
	gw.Secret
	Sealed  int
	Missing []string
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var b gw.Bundle
	if s.bundle != nil {
		b = *s.bundle
	}
	s.mu.Unlock()
	var rows []secretRow
	for _, sec := range b.Secrets {
		row := secretRow{Secret: sec}
		for _, n := range b.Nodes {
			if _, ok := sec.Sealed[n.ID]; ok {
				row.Sealed++
			} else {
				row.Missing = append(row.Missing, n.ID)
			}
		}
		row.Secret.Sealed = nil // the template never gets ciphertext either
		rows = append(rows, row)
	}
	grants := map[string]map[string]bool{}
	for _, p := range b.Projects {
		grants[p.Name] = map[string]bool{}
		for _, n := range p.Secrets {
			grants[p.Name][n] = true
		}
	}
	pub := s.cfg.ControlKey.Public().(ed25519.PublicKey)
	canMint := slices.ContainsFunc(b.ControlKeys, func(k gw.ControlKey) bool { return pub.Equal(k.PublicKey) })
	setPageHeaders(w)
	err := adminTmpl.ExecuteTemplate(w, "admin", map[string]any{
		"Who": who(r), "Version": b.Version, "Flash": r.URL.Query().Get("msg"), "CSRF": s.csrfToken(who(r)),
		"Secrets": rows, "Projects": b.Projects, "Grants": grants, "Nodes": b.Nodes, "CanMint": canMint,
	})
	if err != nil {
		s.cfg.Log.Warn("admin page", "err", err)
	}
}

// newCSRFKey returns a per-process key; restarting gwcp invalidates open forms.
func newCSRFKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

var adminTmpl = template.Must(template.New("admin").Funcs(template.FuncMap{
	"join": strings.Join,
	"has":  func(m map[string]bool, k string) bool { return m[k] },
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
}).Parse(adminHTML))

const adminCSS = `:root{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--line:#e2e2dc;--card:#fff;--acc:#2f6f4f;--bad:#a33;--warn:#9a6a00}
@media (prefers-color-scheme:dark){:root{--bg:#161715;--fg:#e9e9e4;--mut:#9b9b94;--line:#2c2d2a;--card:#1e1f1c;--acc:#6fbf8f;--bad:#e07070;--warn:#e0b050}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:12px 20px;border-bottom:1px solid var(--line);display:flex;gap:16px;flex-wrap:wrap;align-items:baseline}
header a{color:var(--mut);text-decoration:none}header a.on{color:var(--fg);font-weight:600}
main{max-width:1100px;margin:0 auto;padding:16px 20px}h2{margin:26px 0 8px;font-size:17px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:8px 0;overflow-x:auto}
table{width:100%;border-collapse:collapse}td,th{padding:6px;border-bottom:1px solid var(--line);text-align:left;font-size:14px;vertical-align:top}th{color:var(--mut);font-weight:500}
th.r,td.c{text-align:center}code{font:12.5px ui-monospace,monospace;overflow-wrap:anywhere}td code{white-space:nowrap}td.wrap code{white-space:normal;overflow-wrap:break-word}.mut{color:var(--mut);font-size:13px}.bad{color:var(--bad)}.warn{color:var(--warn)}.ok{color:var(--acc)}
input,select,textarea{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
button{font:inherit;padding:5px 12px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
button.p{background:var(--acc);border-color:var(--acc);color:#fff}button.d{color:var(--bad)}form{display:inline}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px}label{display:block;font-size:13px;color:var(--mut)}label input,label select{display:block;width:100%;margin-top:3px;color:var(--fg)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.flash{padding:8px 12px;border:1px solid var(--acc);border-radius:8px;background:var(--card)}
.flash.f{border-color:var(--bad)}
input[type=checkbox]{width:20px;height:20px;accent-color:var(--acc)}th.r{white-space:nowrap}td b{white-space:nowrap}
@media (max-width:700px){main{padding:12px}.card{padding:10px}table{min-width:640px}.grid{grid-template-columns:1fr}
form.row,.row.stack{flex-direction:column;align-items:stretch}form.row label,form.row input,form.row select,form.row button{width:100%}}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px ui-monospace,monospace}`

const adminHTML = `{{define "head"}}<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=referrer content=no-referrer><title>Credential gateway · admin</title><style>` + adminCSS + `</style></head><body>
<header><b>Credential gateway</b><a href="/">Dashboard</a><a href="/admin" class=on>Admin</a><span class=mut>signed in as {{.Who}}</span></header><main>{{end}}

{{define "admin"}}{{template "head" .}}
{{with .Flash}}<div class="flash{{if eq (slice . 0 (len "Failed")) "Failed"}} f{{end}}">{{.}}</div>{{end}}
{{if eq .Version 0}}<div class=card><p>No bundle yet. Create one that trusts this server to mint tokens for every folder (up to 30 days each); then enroll nodes with <code>gwctl node add</code>.</p>
<form method=post action=/admin/init><input type=hidden name=csrf value="{{.CSRF}}"><button class=p>Create bundle</button></form></div>{{end}}
{{if and .Version (not .Nodes)}}<p class=warn>No nodes are enrolled, so secrets cannot be sealed yet. Run <code>gwd keygen</code> on each node and <code>gwctl node add</code> with its public key.</p>{{end}}
<p class=mut>Web admin mode: this server holds the admin signing key. Each change signs a new bundle (now v{{.Version}}) that reaches the nodes within a second. Secret values are sealed to the {{len .Nodes}} enrolled node(s) as soon as you save, and can never be shown again.</p>

<h2>Secrets</h2>
<div class=card><table><tr><th>Name</th><th>Placeholder boxes see</th><th>Sent only to</th><th>Policy</th><th>Last rotated</th><th></th></tr>
{{range .Secrets}}<tr><td><b>{{.Name}}</b>{{if .Canary}} <span class=warn>canary</span>{{end}}<br><span class=mut>v{{.Version}} · sealed to {{.Sealed}} node(s){{with .Missing}} · <span class=bad>not sealed to {{join . ", "}}: rotate it</span>{{end}}</span></td>
<td><code>{{.Placeholder}}</code></td><td class=wrap>{{range $i, $h := .Hosts}}{{if $i}}<br>{{end}}<code>{{$h}}</code>{{end}}</td>
<td class="mut wrap">{{with .BaseURL}}base <code>{{.}}</code><br>{{end}}{{with .Prefix}}prefix <code>{{.}}</code><br>{{end}}{{with .Methods}}methods {{join . ", "}}{{end}}</td>
<td class=mut>{{date .Updated}}</td>
<td><form method=post action=/admin/secret-delete onsubmit="return confirm('Delete {{.Name}}? Boxes lose access to it at once.')"><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=name value="{{.Name}}"><button class=d>Delete</button></form></td></tr>
{{else}}<tr><td colspan=6 class=mut>No secrets yet.</td></tr>{{end}}</table></div>

<h2>Add a secret, or rotate one</h2>
<div class=card><form method=post action=/admin/secret autocomplete=off style="display:block">
<input type=hidden name=csrf value="{{.CSRF}}">
<div class=grid>
<label>Name <input name=name required pattern="[A-Z][A-Z0-9_]{1,63}" placeholder="GH_TOKEN" list=secret-names></label>
<label>Value <span class=row style="margin-top:3px"><input id=value name=value type=password required minlength=8 autocomplete=new-password spellcheck=false style="flex:1;display:inline-block;margin:0">
<button type=button id=toggle onclick="var v=document.getElementById('value');var s=v.type==='password';v.type=s?'text':'password';this.textContent=s?'Hide':'Show'">Show</button></span></label>
<label>Mode <select name=mode><option value=set>Add, or replace value and policy</option><option value=rotate>Rotate value only (keep policy)</option></select></label>
</div><div class=grid style="margin-top:8px">
<label>Hosts the value may go to <input name=hosts placeholder="api.example.com, *.example.com"></label>
<label>Base URL (reverse mode) <input name=base_url placeholder="https://api.example.com"></label>
<label>Placeholder prefix <input name=prefix placeholder="sk_live_"></label>
<label>Allowed methods <input name=methods placeholder="GET, POST (empty: any)"></label>
</div>
<p class=row><label style="display:inline"><input type=checkbox name=canary style="display:inline;width:auto"> Canary (never injected; any use alarms)</label></p>
<datalist id=secret-names>{{range .Secrets}}<option value="{{.Name}}">{{end}}</datalist>
<p><button class=p>Seal and save</button></p>
<p class=mut>Replacing an existing name rotates it: boxes keep the same placeholder. Leave hosts empty for GH_TOKEN, HF_TOKEN, OPENAI_API_KEY, ANTHROPIC_API_KEY or STRIPE_API_KEY to use their defaults. With mode "Add, or replace", the policy fields above replace the current ones.</p>
</form></div>

<h2>Folders (projects) and grants</h2>
<p class=mut>A folder is a project: boxes minted for it can use exactly the secrets ticked in its row. A secret is stored once however many folders use it.</p>
<div class=card><table><tr><th>Folder</th>{{range .Secrets}}<th class=r><code>{{.Name}}</code></th>{{end}}<th></th></tr>
{{range $p := .Projects}}{{$g := index $.Grants $p.Name}}<tr><td><b>{{$p.Name}}</b><br><span class=mut>{{len $p.Secrets}} secret(s)</span>
<form id="g-{{$p.Name}}" method=post action=/admin/grants><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=project value="{{$p.Name}}"></form></td>
{{range $.Secrets}}<td class=c><input type=checkbox form="g-{{$p.Name}}" name=secret value="{{.Name}}" aria-label="grant {{.Name}} to {{$p.Name}}"{{if has $g .Name}} checked{{end}}></td>{{end}}
<td><span class=row><button class=p form="g-{{$p.Name}}">Save grants</button>
<form method=post action=/admin/project-delete onsubmit="return confirm('Delete folder {{$p.Name}}? Its box tokens stop working.')"><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=name value="{{$p.Name}}"><button class=d>Delete</button></form></span></td></tr>
{{else}}<tr><td class=mut>No folders yet.</td></tr>{{end}}</table>
<form method=post action=/admin/project class=row style="margin-top:10px"><input type=hidden name=csrf value="{{.CSRF}}">
<input name=name required pattern="[a-z0-9][a-z0-9._-]{0,62}" placeholder="new-folder">
<select name=clone><option value="">empty</option>{{range .Projects}}<option value="{{.Name}}">clone grants of {{.Name}}</option>{{end}}</select>
<button class=p>Create folder</button></form></div>

<h2>Mint a box token</h2>
<div class=card>{{if not .CanMint}}<p class=bad>This server's control key is not in the bundle, so nodes would refuse its tokens: run <code>gwctl control add</code> with the key from <code>gwcp keygen</code>.</p>{{end}}
<form method=post action=/admin/mint class=row><input type=hidden name=csrf value="{{.CSRF}}">
<label>Folder <select name=project required>{{range .Projects}}<option>{{.Name}}</option>{{end}}</select></label>
<label>Box name <input name=box required pattern="[a-z0-9][a-z0-9._-]{0,62}" placeholder="box-1"></label>
<label>Valid for <select name=ttl><option>1h</option><option>8h</option><option selected>24h</option><option>168h</option><option>720h</option></select></label>
<button class=p style="align-self:end">Mint token</button></form>
<p class=mut>The token is shown once, on the next page. Revoke it from the dashboard.</p></div>
</main></body></html>{{end}}

{{define "minted"}}{{template "head" .}}
<h2>Token {{.Rec.ID}} for {{.Rec.Project}}/{{.Rec.Box}}</h2>
<p class=warn>Copy it now: it is shown only on this page and is not stored anywhere. Valid until {{date .Rec.Expires}}.</p>
<div class=card><pre id=env>{{.Env}}</pre>
<button class=p id=copy onclick="navigator.clipboard.writeText(document.getElementById('env').textContent).then(()=>{this.textContent='Copied'})">Copy env block</button>
<a href="/admin" style="margin-left:12px">Done</a></div>
<p class=mut>On the box: save this as its environment, install the gateway CA at /etc/credgw/gateway-ca.pem (MITM mode only), and use deploy/box/gw-env.</p>
</main></body></html>{{end}}`
