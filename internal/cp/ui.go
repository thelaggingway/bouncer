package cp

import (
	"bytes"
	"crypto/ed25519"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/thelaggingway/bouncer/internal/ca"
	"github.com/thelaggingway/bouncer/internal/gw"
)

//go:embed ui/*.html ui/app.css ui/app.js
var uiFiles embed.FS

var uiTemplates = template.Must(template.New("ui").Funcs(template.FuncMap{
	"join":   strings.Join,
	"has":    slices.Contains[[]string, string],
	"args":   func(values ...any) []any { return values },
	"ago":    ago,
	"date":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"until":  func(t time.Time) string { return max(time.Until(t).Round(time.Minute), 0).String() },
	"ms":     func(v float64) string { return fmt.Sprintf("%.0f ms", v) },
	"failed": func(s string) bool { return strings.HasPrefix(s, "Failed:") },
	"alarm":  isAlarm,
	"secretSwitch": func(row secretRow) switchRow {
		return switchRow{Kind: "secret", Name: row.Name, From: "secrets", Off: row.Killed}
	},
}).ParseFS(uiFiles, "ui/*.html"))

func ago(t time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	d := max(time.Since(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func uiAsset(name, contentType string) http.HandlerFunc {
	data, err := uiFiles.ReadFile("ui/" + name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(data)
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page, title string, data any) {
	section := page
	switch page {
	case "secret-form":
		section = "secrets"
	case "minted":
		section = "folders"
	}
	view := struct {
		Title, Section, Who, CSRF, Flash string
		WebAdmin                         bool
		Data                             any
	}{title, section, who(r), s.csrfToken(who(r)), r.URL.Query().Get("msg"), s.WebAdmin(), data}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	var buf bytes.Buffer
	if err := uiTemplates.ExecuteTemplate(&buf, page, view); err != nil {
		// Template errors can include data. Log only which template failed.
		s.cfg.Log.Error("could not render page", "page", page)
		http.Error(w, "could not render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

type secretRow struct {
	gw.Secret                 // Sealed is cleared before rendering
	Folders, Missing, Reverse []string
	Calls                     int
	Killed                    bool
}

func (s *Server) secretsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	data := struct {
		Rows             []secretRow
		Projects         []gw.Project
		Total            int
		Version          int64
		NodeCount        int
		Q, Folder, State string
		Canary, Unsealed bool
	}{Q: strings.TrimSpace(q.Get("q")), Folder: q.Get("folder"), State: q.Get("state"), Canary: q.Get("canary") == "1", Unsealed: q.Get("unsealed") == "1"}
	s.mu.Lock()
	b, killed := s.bundle, slices.Clone(s.st.Rev.Secrets)
	s.mu.Unlock()
	if b != nil {
		data.Version, data.NodeCount, data.Total, data.Projects = b.Version, len(b.Nodes), len(b.Secrets), b.Projects
		calls := map[string]int{}
		for _, row := range s.events.summary(time.Now().Add(-24*time.Hour), func(e gw.Event) []string { return e.Secrets }) {
			calls[row.Key] = row.Calls
		}
		for _, sec := range b.Secrets {
			row := secretRow{Secret: sec, Calls: calls[sec.Name], Killed: slices.Contains(killed, sec.Name)}
			row.Sealed = nil
			for _, p := range b.Projects {
				if slices.Contains(p.Secrets, sec.Name) {
					row.Folders = append(row.Folders, p.Name)
				}
			}
			for _, n := range b.Nodes {
				if len(sec.Sealed[n.ID]) == 0 {
					row.Missing = append(row.Missing, n.ID)
				}
				if n.ReverseURL != "" && sec.BaseURL != "" && !sec.Canary {
					row.Reverse = append(row.Reverse, strings.TrimRight(n.ReverseURL, "/")+"/t/$GW_TOKEN/p/"+sec.Name)
				}
			}
			search := strings.ToLower(strings.Join([]string{sec.Name, sec.Placeholder(), strings.Join(sec.Hosts, " "), sec.BaseURL}, " "))
			if !strings.Contains(search, strings.ToLower(data.Q)) || (data.Folder != "" && !slices.Contains(row.Folders, data.Folder)) ||
				(data.State == "active" && row.Killed) || (data.State == "killed" && !row.Killed) || (data.Canary && !row.Canary) ||
				(data.Unsealed && len(row.Missing) == 0) {
				continue
			}
			data.Rows = append(data.Rows, row)
		}
	}
	s.render(w, r, "secrets", "Secrets", data)
}

func (s *Server) secretForm(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Rotate, Edit, HasNodes bool
		Secret                 gw.Secret
		Projects               []gw.Project
		Folders, Methods       []string
		MethodSet              map[string]bool
	}{
		Rotate:    r.URL.Path == "/admin/secrets/rotate",
		Edit:      r.URL.Path == "/admin/secrets/edit",
		Methods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
		MethodSet: map[string]bool{},
	}
	s.mu.Lock()
	b := s.bundle
	s.mu.Unlock()
	if b != nil {
		data.HasNodes, data.Projects = len(b.Nodes) != 0, b.Projects
	}
	title := "Add secret"
	if data.Rotate || data.Edit {
		name := r.URL.Query().Get("name")
		if b == nil || b.Secret(name) == nil {
			http.NotFound(w, r)
			return
		}
		data.Secret = *b.Secret(name)
		data.Secret.Sealed = nil
		for _, m := range data.Secret.Methods {
			data.MethodSet[m] = true
		}
		for _, p := range b.Projects {
			if slices.Contains(p.Secrets, name) {
				data.Folders = append(data.Folders, p.Name)
			}
		}
		if data.Rotate {
			title = "Rotate secret"
		} else {
			title = "Edit policy"
		}
	}
	s.render(w, r, "secret-form", title, data)
}

func (s *Server) foldersPage(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Projects   []gw.Project
		Folder     *gw.Project
		Tokens     []tokenRow
		Names      []string
		MaxTTL     time.Duration
		DefaultTTL string
		Ready      bool
	}{}
	s.mu.Lock()
	if b := s.bundle; b != nil {
		data.Ready, data.Projects = true, b.Projects
		if name := r.URL.Query().Get("folder"); name != "" {
			data.Folder = b.Project(name)
		} else if len(b.Projects) > 0 {
			data.Folder = &b.Projects[0]
		}
		if data.Folder != nil {
			data.Tokens = s.tokenRowsLocked(time.Now(), data.Folder.Name)
			for _, sec := range b.Secrets {
				data.Names = append(data.Names, sec.Name)
			}
			pub := s.cfg.ControlKey.Public().(ed25519.PublicKey)
			for _, key := range b.ControlKeys {
				if pub.Equal(key.PublicKey) && key.Allows(data.Folder.Name) {
					data.MaxTTL = time.Duration(key.MaxTTL) * time.Second
					data.DefaultTTL = min(24*time.Hour, data.MaxTTL).String()
					if data.MaxTTL >= 24*time.Hour {
						data.DefaultTTL = "24h"
					}
					break
				}
			}
		}
	}
	s.mu.Unlock()
	s.render(w, r, "folders", "Folders", data)
}

func (s *Server) nodesPage(w http.ResponseWriter, r *http.Request) {
	type nodeRow struct {
		NodeStatus
		Pin, Proxy, Reverse string
		Missing             []string
	}
	data := struct {
		Version   int64
		Issued    time.Time
		Nodes     []nodeRow
		CADomains []string
	}{}
	s.mu.Lock()
	version, nodes := s.statusLocked()
	b := s.bundle
	s.mu.Unlock()
	if b != nil {
		data.Version, data.Issued = version, b.IssuedAt
		var hosts []string
		for _, sec := range b.Secrets {
			if !sec.Canary {
				hosts = append(hosts, sec.Hosts...)
			}
		}
		data.CADomains = ca.PermittedDomains(hosts)
		for i, n := range b.Nodes {
			row := nodeRow{NodeStatus: nodes[i], Pin: gw.B64.EncodeToString(n.PublicKey), Proxy: n.ProxyURL, Reverse: n.ReverseURL}
			for _, sec := range b.Secrets {
				if len(sec.Sealed[n.ID]) == 0 {
					row.Missing = append(row.Missing, sec.Name)
				}
			}
			data.Nodes = append(data.Nodes, row)
		}
	}
	s.render(w, r, "nodes", "Nodes", data)
}
