package cp

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

type switchRow struct {
	Kind, Name, From string
	Off              bool
}

type tokenRow struct {
	Rec     TokenRecord
	Revoked bool
	Blocked bool // project or box switch is off
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Version                                 int64
		Calls, Alarms, HealthyNodes, LiveTokens int
		Nodes                                   []NodeStatus
		Hosts                                   []Row
		Switches                                []switchRow
		Tokens                                  []tokenRow
	}{}
	now := time.Now()
	boxes := map[string]bool{}
	data.Hosts = s.events.summary(now.Add(-24*time.Hour), func(e gw.Event) []string {
		if e.Project != "" && e.Box != "" {
			boxes[e.Project+"/"+e.Box] = true
		}
		if e.Host == "" {
			return []string{"(no host)"}
		}
		return []string{e.Host}
	})
	for _, h := range data.Hosts {
		data.Calls += h.Calls
		data.Alarms += h.Alarms
	}
	s.mu.Lock()
	data.Version, data.Nodes = s.statusLocked()
	rev := s.st.Rev
	add := func(kind string, names map[string]bool, off []string) {
		for _, name := range off {
			names[name] = true
		}
		ordered := make([]string, 0, len(names))
		for name := range names {
			ordered = append(ordered, name)
		}
		slices.Sort(ordered)
		for _, name := range ordered {
			data.Switches = append(data.Switches, switchRow{Kind: kind, Name: name, Off: slices.Contains(off, name)})
		}
	}
	projects, secrets := map[string]bool{}, map[string]bool{}
	if s.bundle != nil {
		for _, p := range s.bundle.Projects {
			projects[p.Name] = true
		}
		for _, sec := range s.bundle.Secrets {
			secrets[sec.Name] = true
		}
	}
	for _, row := range s.tokenRowsLocked(now, "") {
		boxes[row.Rec.Project+"/"+row.Rec.Box] = true
		if !row.Revoked && !row.Blocked {
			data.LiveTokens++
		}
		if len(data.Tokens) < 10 {
			data.Tokens = append(data.Tokens, row)
		}
	}
	add("project", projects, rev.Projects)
	add("box", boxes, rev.Boxes)
	add("secret", secrets, rev.Secrets)
	s.mu.Unlock()
	for _, n := range data.Nodes {
		if n.Healthy {
			data.HealthyNodes++
		}
	}
	s.render(w, r, "overview", "Overview", data)
}

func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Tokens                []tokenRow
		Live, Revoked, Blocked int
	}{}
	s.mu.Lock()
	data.Tokens = s.tokenRowsLocked(time.Now(), "")
	s.mu.Unlock()
	for _, row := range data.Tokens {
		switch {
		case row.Revoked:
			data.Revoked++
		case row.Blocked:
			data.Blocked++
		default:
			data.Live++
		}
	}
	s.render(w, r, "tokens", "Tokens", data)
}

// tokenRowsLocked returns unexpired records, newest first. Callers hold s.mu.
func (s *Server) tokenRowsLocked(now time.Time, project string) []tokenRow {
	var rows []tokenRow
	for i := len(s.st.Tokens) - 1; i >= 0; i-- {
		t := s.st.Tokens[i]
		if !t.Expires.After(now) || (project != "" && t.Project != project) {
			continue
		}
		_, revoked := s.st.Rev.Tokens[t.ID]
		blocked := s.bundle == nil || s.bundle.Project(t.Project) == nil || slices.Contains(s.st.Rev.Projects, t.Project) ||
			slices.Contains(s.st.Rev.Boxes, t.Project+"/"+t.Box)
		rows = append(rows, tokenRow{Rec: t, Revoked: revoked, Blocked: blocked})
	}
	return rows
}

func (s *Server) uiAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "revoke" && action != "restore" && action != "extend" {
		http.NotFound(w, r)
		return
	}
	if !s.parseAdminForm(w, r) {
		return
	}
	var msg string
	if action == "extend" {
		id := r.PostFormValue("value")
		add, err := parseDuration(r.PostFormValue("add"))
		if err != nil {
			msg = "Failed: extension must be a duration like 1h, 24h, 7d, 30d, or 1y"
		} else if rec, err := s.ExtendToken(id, add); err != nil {
			msg = "Failed: " + err.Error()
		} else {
			msg = fmt.Sprintf("Token for %s/%s extended by %s (expires in %s).", rec.Project, rec.Box, add, max(time.Until(rec.Expires).Round(time.Minute), 0))
			s.cfg.Log.Info("token extended via ui", "id", rec.ID, "project", rec.Project, "box", rec.Box, "add", add, "by", who(r))
		}
	} else {
		req := RevokeRequest{Kind: r.PostFormValue("kind"), Value: r.PostFormValue("value")}
		msg = fmt.Sprintf("%s %s restored.", req.Kind, req.Value)
		if action == "revoke" {
			msg = fmt.Sprintf("%s %s switched off.", req.Kind, req.Value)
		}
		if err := s.Revoke(req, action == "revoke"); err != nil {
			msg = "Failed: " + err.Error()
		} else {
			s.cfg.Log.Info("revocation changed", "kind", req.Kind, "value", req.Value, "action", action, "by", who(r))
		}
	}
	path := "/"
	query := url.Values{}
	switch r.PostFormValue("from") {
	case "tokens":
		path = "/tokens"
	case "secrets":
		if s.WebAdmin() {
			path = "/admin/secrets"
		}
	case "folders":
		if s.WebAdmin() {
			path = "/admin/folders"
			query.Set("folder", r.PostFormValue("folder"))
		}
	}
	query.Set("msg", msg)
	http.Redirect(w, r, path+"?"+query.Encode(), http.StatusSeeOther)
}
