package cp

// Web admin is opt-in: this server holds the root of trust when enabled.
// Secret values arrive in a POST, are sealed to every enrolled node and
// dropped. They are never stored as plaintext, logged, or rendered back.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thelaggingway/bouncer/internal/bundle"
	"github.com/thelaggingway/bouncer/internal/gw"
)

// WebAdmin reports whether the web admin is enabled.
func (s *Server) WebAdmin() bool { return s.cfg.AdminSigningKey != nil }

func (s *Server) adminRoutes(mux *http.ServeMux) {
	if !s.WebAdmin() {
		return // routes absent: 404
	}
	redirect := s.admin(func(w http.ResponseWriter, r *http.Request) {
		u := url.URL{Path: "/admin/secrets", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin", redirect)
	mux.HandleFunc("GET /admin/{$}", redirect)
	mux.HandleFunc("GET /admin/secrets", s.admin(s.secretsPage))
	mux.HandleFunc("GET /admin/secrets/new", s.admin(s.secretForm))
	mux.HandleFunc("GET /admin/secrets/rotate", s.admin(s.secretForm))
	mux.HandleFunc("GET /admin/secrets/edit", s.admin(s.secretForm))
	mux.HandleFunc("GET /admin/folders", s.admin(s.foldersPage))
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
		cur, err := gw.OpenBundle(s.st.Bundle, s.cfg.AdminKey)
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
	if s.cfg.Bridge != nil {
		if err := s.cfg.Bridge.Publish(signed, &b); err != nil {
			return err
		}
	}
	return s.setBundle(signed, &b)
}

// csrfToken is tied to the signed-in identity and keyed by a per-process secret.
func (s *Server) csrfToken(id string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil))
}

type adminBearerKey struct{}

// sameOrigin requires browser evidence that a POST came from this site.
// The fallback checks the host because TLS may have terminated at Tailscale.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return true
	case "":
		o, err := url.Parse(r.Header.Get("Origin"))
		return err == nil && (o.Scheme == "https" || o.Scheme == "http") && o.Host == r.Host && o.User == nil
	}
	return false
}

func (s *Server) parseAdminForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return false
	}
	viaBearer, _ := r.Context().Value(adminBearerKey{}).(bool)
	if !viaBearer && (!sameOrigin(r) || !hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(s.csrfToken(who(r))))) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) adminAction(w http.ResponseWriter, r *http.Request) {
	if !s.parseAdminForm(w, r) {
		return
	}
	f := r.PostFormValue
	action := r.PathValue("action")
	path := "/admin/secrets"
	query := url.Values{}
	var msg string
	var err error
	switch action {
	case "secret":
		name := strings.TrimSpace(f("name"))
		value := strings.TrimSpace(f("value"))
		r.PostForm.Del("value")
		r.Form.Del("value")
		mode := f("mode")
		pol := bundle.Policy{Hosts: fields(strings.ToLower(f("hosts"))), Methods: fields(strings.ToUpper(strings.Join(r.PostForm["methods"], ",")))}
		prefix, base, canary := strings.TrimSpace(f("prefix")), strings.TrimSpace(f("base_url")), f("canary") == "on"
		pol.Prefix, pol.BaseURL, pol.Canary = &prefix, &base, &canary
		if pol.Methods == nil {
			pol.Methods = []string{}
		}
		var sec *gw.Secret
		err = s.Edit(func(b *gw.Bundle) error {
			if mode == "new" && b.Secret(name) != nil {
				return errors.New("that name is already in use; rotate the existing secret instead")
			}
			var e error
			sec, e = bundle.SetSecret(b, name, value, pol, mode == "rotate", time.Now())
			if e != nil || mode == "rotate" {
				return e
			}
			for _, folder := range r.PostForm["folder"] {
				if err := bundle.Grant(b, folder, true, name); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			if mode == "new" {
				path = "/admin/secrets/new"
			} else if mode == "rotate" && gw.NameRE.MatchString(name) {
				path = "/admin/secrets/rotate"
				query.Set("name", name)
			}
			break
		}
		verb := "saved"
		if sec.Version > 1 {
			verb = "rotated"
		}
		msg = fmt.Sprintf("%s %s (v%d). Boxes use %s.", name, verb, sec.Version, sec.Placeholder())
		s.cfg.Log.Info("secret set via web admin", "secret", name, "version", sec.Version, "by", who(r))
	case "secret-policy":
		name := strings.TrimSpace(f("name"))
		pol := bundle.Policy{Hosts: fields(strings.ToLower(f("hosts"))), Methods: fields(strings.ToUpper(strings.Join(r.PostForm["methods"], ",")))}
		prefix, base, canary := strings.TrimSpace(f("prefix")), strings.TrimSpace(f("base_url")), f("canary") == "on"
		pol.Prefix, pol.BaseURL, pol.Canary = &prefix, &base, &canary
		if pol.Methods == nil {
			pol.Methods = []string{}
		}
		var sec *gw.Secret
		err = s.Edit(func(b *gw.Bundle) error {
			var e error
			sec, e = bundle.UpdateSecretPolicy(b, name, pol)
			return e
		})
		if err != nil {
			if gw.NameRE.MatchString(name) {
				path = "/admin/secrets/edit"
				query.Set("name", name)
			}
			break
		}
		msg = fmt.Sprintf("%s policy updated. Boxes use %s.", name, sec.Placeholder())
		s.cfg.Log.Info("secret policy updated via web admin", "secret", name, "by", who(r))
	case "secret-delete":
		name := f("name")
		err = s.Edit(func(b *gw.Bundle) error { return bundle.DeleteSecret(b, name) })
		msg = name + " deleted."
	case "project", "project-clone":
		path = "/admin/folders"
		name, clone := strings.TrimSpace(f("name")), f("clone")
		err = s.Edit(func(b *gw.Bundle) error {
			if action == "project-clone" {
				clone = name
				if b.Project(clone) == nil {
					return errors.New("folder to clone no longer exists")
				}
				// A deleted folder's unexpired tokens must not gain the clone's grants.
				now := time.Now()
				reserved := make(map[string]bool)
				for _, token := range s.st.Tokens {
					if token.Expires.After(now) {
						reserved[token.Project] = true
					}
				}
				for n := 1; ; n++ {
					suffix := "-copy"
					if n > 1 {
						suffix += fmt.Sprintf("-%d", n)
					}
					name = clone[:min(len(clone), 63-len(suffix))] + suffix
					if b.Project(name) == nil && !reserved[name] {
						break
					}
				}
			}
			return bundle.AddProject(b, name, clone)
		})
		if err == nil {
			query.Set("folder", name)
		}
		msg = "Folder " + name + " created."
		if clone != "" {
			msg = fmt.Sprintf("Folder %s created with %s's grants.", name, clone)
		}
	case "project-delete":
		path = "/admin/folders"
		name := f("name")
		err = s.Edit(func(b *gw.Bundle) error { return bundle.DeleteProject(b, name) })
		msg = "Folder " + name + " deleted; its tokens stop working."
	case "grants":
		path = "/admin/folders"
		project := f("project")
		query.Set("folder", project)
		err = s.Edit(func(b *gw.Bundle) error { return bundle.SetGrants(b, project, r.PostForm["secret"]) })
		msg = "Grants for " + project + " saved."
	case "init":
		pub := s.controlPub()
		err = s.Edit(func(b *gw.Bundle) error {
			if pub == nil {
				return errors.New("the control plane's public key is unknown")
			}
			if b.Version != 0 {
				return errors.New("a bundle already exists")
			}
			b.Nodes, b.Secrets, b.Projects = []gw.Node{}, []gw.Secret{}, []gw.Project{}
			b.ControlKeys = []gw.ControlKey{{PublicKey: pub, Projects: []string{"*"}, MaxTTL: int64((365 * 24 * time.Hour).Seconds())}}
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
	query.Set("msg", msg)
	http.Redirect(w, r, path+"?"+query.Encode(), http.StatusSeeOther)
}

func fields(v string) []string {
	out := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(out) == 0 {
		return nil
	}
	return out
}

// mintPage shows the signed token only in this POST response. The server stores
// its ID and metadata, but has no GET route or cached result with the token.
func (s *Server) mintPage(w http.ResponseWriter, r *http.Request) {
	project, box := r.PostFormValue("project"), strings.TrimSpace(r.PostFormValue("box"))
	fail := func(msg string) {
		q := url.Values{"folder": {project}, "msg": {"Failed: " + msg}}
		http.Redirect(w, r, "/admin/folders?"+q.Encode(), http.StatusSeeOther)
	}
	ttl, err := parseDuration(r.PostFormValue("ttl"))
	if err != nil || ttl < time.Minute {
		fail("TTL must be at least 1m; use a duration like 30m, 24h, 7d, 30d, or 1y")
		return
	}
	req := MintRequest{Project: project, Box: box, TTLSeconds: int64(ttl.Seconds())}
	var tok string
	var rec TokenRecord
	if s.cfg.Bridge != nil {
		tok, rec, err = s.cfg.Bridge.Mint(req) // the remote holds the control key
	}
	s.mu.Lock()
	if s.cfg.Bridge == nil {
		tok, rec, err = s.mintLocked(req, who(r))
	}
	b := s.bundle // immutable snapshot used to authorize minting
	s.mu.Unlock()
	if err != nil {
		fail(err.Error())
		return
	}
	env, err := bundle.EnvBlock(b, project, tok)
	if err != nil {
		fail(err.Error())
		return
	}
	var initCmd, evalCmd string
	for _, node := range b.Nodes {
		if node.ReverseURL != "" {
			u := strings.TrimRight(node.ReverseURL, "/") + "/t/" + tok
			initCmd = "curl -fsSL " + u + "/init | bash && source ~/.bouncer.env"
			evalCmd = `eval "$(curl -fsSL ` + u + `/env)"`
			break
		}
	}
	s.cfg.Log.Info("token minted via web admin", "id", rec.ID, "project", project, "box", box, "by", who(r))
	s.render(w, r, "minted", "Token minted", struct {
		Rec                          TokenRecord
		Token, Env, InitCmd, EvalCmd string
	}{rec, tok, env, initCmd, evalCmd})
}

// newCSRFKey returns a per-process key; restarting gwcp invalidates open forms.
func newCSRFKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}
