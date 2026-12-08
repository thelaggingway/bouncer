package cp

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/thelaggingway/credgw/internal/gw"
)

var page = template.Must(template.New("page").Funcs(template.FuncMap{
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		d := time.Since(t).Round(time.Second)
		switch {
		case d < time.Minute:
			return fmt.Sprintf("%ds ago", int(d.Seconds()))
		case d < time.Hour:
			return fmt.Sprintf("%dm ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%dh ago", int(d.Hours()))
		}
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	},
	"until": func(t time.Time) string { return time.Until(t).Round(time.Minute).String() },
	"ms":    func(v float64) string { return fmt.Sprintf("%.0f ms", v) },
}).Parse(`<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Credential gateway</title><style>
:root{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--line:#e2e2dc;--card:#fff;--acc:#2f6f4f;--bad:#a33;--warn:#9a6a00}
@media (prefers-color-scheme:dark){:root{--bg:#161715;--fg:#e9e9e4;--mut:#9b9b94;--line:#2c2d2a;--card:#1e1f1c;--acc:#6fbf8f;--bad:#e07070;--warn:#e0b050}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:12px 20px;border-bottom:1px solid var(--line)}main{max-width:1100px;margin:0 auto;padding:16px 20px}
h2{margin:24px 0 8px;font-size:17px}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:8px 0;overflow-x:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}.stat b{display:block;font-size:20px}.stat span{color:var(--mut);font-size:13px}
table{width:100%;border-collapse:collapse}td,th{padding:6px;border-bottom:1px solid var(--line);text-align:left;font-size:14px;vertical-align:top}th{color:var(--mut);font-weight:500}
code{font:12.5px ui-monospace,monospace}.mut{color:var(--mut)}.ok{color:var(--acc)}.bad{color:var(--bad)}.warn{color:var(--warn)}
button{font:inherit;padding:3px 10px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--bad);cursor:pointer}button.r{color:var(--acc)}
form{display:inline}.flash{padding:8px 12px;border:1px solid var(--acc);border-radius:8px;background:var(--card)}
</style></head><body><header><b>Credential gateway</b>{{if .WebAdmin}} <a href="/admin">Admin: secrets, folders, tokens</a>{{end}} <span class=mut>· signed in as {{.Who}} · bundle v{{.Version}}</span></header><main>
{{with .Flash}}<div class=flash>{{.}}</div>{{end}}
<div class=grid>
 <div class="card stat"><b>{{.Calls}}</b><span>Calls, last 24 h</span></div>
 <div class="card stat"><b class="{{if .Alarms}}bad{{else}}ok{{end}}">{{.Alarms}}</b><span>Alarms (stray, leak, canary)</span></div>
 <div class="card stat"><b>{{.HealthyNodes}} / {{len .Nodes}}</b><span>Nodes polling</span></div>
 <div class="card stat"><b>{{.LiveTokens}}</b><span>Live box tokens</span></div>
</div>

<h2>Nodes</h2><div class=card><table><tr><th>Node</th><th>Last poll</th><th>Has bundle</th><th></th></tr>
{{range .Nodes}}<tr><td><code>{{.ID}}</code></td><td>{{ago .LastSeen}}</td><td>v{{.Version}}</td>
<td>{{if .Healthy}}<span class=ok>healthy</span>{{else}}<span class=bad>not polling</span>{{end}}</td></tr>{{end}}</table></div>

<h2>Kill switches</h2><div class=card><table><tr><th>What</th><th>Name</th><th>Calls 24 h</th><th>Errors</th><th>p50 / p95</th><th></th></tr>
{{range .Projects}}<tr><td>project</td><td><code>{{.Row.Key}}</code></td><td>{{.Row.Calls}}</td><td>{{.Row.Errors}}</td><td>{{ms .Row.P50}} / {{ms .Row.P95}}</td><td>{{template "switch" .}}</td></tr>{{end}}
{{range .Boxes}}<tr><td>box</td><td><code>{{.Row.Key}}</code></td><td>{{.Row.Calls}}</td><td>{{.Row.Errors}}</td><td>{{ms .Row.P50}} / {{ms .Row.P95}}</td><td>{{template "switch" .}}</td></tr>{{end}}
{{range .Secrets}}<tr><td>secret</td><td><code>{{.Row.Key}}</code></td><td>{{.Row.Calls}}</td><td>{{.Row.Errors}}</td><td>{{ms .Row.P50}} / {{ms .Row.P95}}</td><td>{{template "switch" .}}</td></tr>{{end}}
</table><p class=mut>Switching off reaches every polling node within about a second and cuts its open connections.</p></div>

<h2>Calls by host, last 24 h</h2><div class=card><table><tr><th>Host</th><th>Calls</th><th>Errors</th><th>Alarms</th><th>p50 / p95</th><th>Last</th></tr>
{{range .Hosts}}<tr><td><code>{{.Key}}</code></td><td>{{.Calls}}</td><td>{{.Errors}}</td><td>{{if .Alarms}}<span class=bad>{{.Alarms}}</span>{{else}}0{{end}}</td><td>{{ms .P50}} / {{ms .P95}}</td><td>{{ago .Last}}</td></tr>{{end}}</table></div>

<h2>Box tokens</h2><div class=card><table><tr><th>Token</th><th>Project / box</th><th>Expires in</th><th>Minted by</th><th></th></tr>
{{range .Tokens}}<tr><td><code>{{.Rec.ID}}</code></td><td><code>{{.Rec.Project}}/{{.Rec.Box}}</code></td><td>{{until .Rec.Expires}}</td><td class=mut>{{.Rec.MintedBy}}</td>
<td>{{if .Revoked}}<span class=mut>revoked</span> <form method=post action=/ui/restore><input type=hidden name=kind value=token><input type=hidden name=value value="{{.Rec.ID}}"><button class=r>Restore</button></form>{{else}}<form method=post action=/ui/revoke onsubmit="return confirm('Revoke {{.Rec.ID}}?')"><input type=hidden name=kind value=token><input type=hidden name=value value="{{.Rec.ID}}"><button>Revoke</button></form>{{end}}</td></tr>{{end}}</table></div>

<h2>Recent events</h2><div class=card><table><tr><th>When</th><th>Node</th><th>What</th><th>Box</th><th>Request</th><th>Status</th><th>Secrets</th><th>Note</th></tr>
{{range .Events}}<tr><td class=mut>{{ago .TS}}</td><td><code>{{.Node}}</code></td><td class="{{if .Alarm}}bad{{else if eq .Kind "swap"}}ok{{end}}">{{.Kind}}</td>
<td><code>{{.Project}}/{{.Box}}</code></td><td><code>{{.Method}} {{.Host}}{{.Path}}</code></td><td>{{.Status}}</td><td>{{range .Secrets}}{{.}} {{end}}</td>
<td class=mut>{{if .Stray}}stray: {{range .Stray}}{{.}} {{end}}{{end}}{{.Note}}</td></tr>{{end}}</table>
<p class=mut>Metadata only: no secret values, tokens, bodies or query strings are ever recorded.</p></div>
</main></body></html>
{{define "switch"}}{{if .Off}}<span class=bad>off</span> <form method=post action=/ui/restore><input type=hidden name=kind value="{{.Kind}}"><input type=hidden name=value value="{{.Row.Key}}"><button class=r>Turn on</button></form>{{else}}<form method=post action=/ui/revoke onsubmit="return confirm('Switch off {{.Kind}} {{.Row.Key}}?')"><input type=hidden name=kind value="{{.Kind}}"><input type=hidden name=value value="{{.Row.Key}}"><button>Kill</button></form>{{end}}{{end}}`))

type switchRow struct {
	Kind string
	Row  Row
	Off  bool
}

type tokenRow struct {
	Rec     TokenRecord
	Revoked bool
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	since := time.Now().Add(-24 * time.Hour)
	version, nodes := s.Status()
	healthy := 0
	for _, n := range nodes {
		if n.Healthy {
			healthy++
		}
	}
	one := func(f func(gw.Event) string) func(gw.Event) []string {
		return func(e gw.Event) []string {
			if v := f(e); v != "" {
				return []string{v}
			}
			return nil
		}
	}
	byProject := s.events.summary(since, one(func(e gw.Event) string { return e.Project }))
	byBox := s.events.summary(since, one(func(e gw.Event) string {
		if e.Box == "" {
			return ""
		}
		return e.Project + "/" + e.Box
	}))
	bySecret := s.events.summary(since, func(e gw.Event) []string { return e.Secrets })
	byHost := s.events.summary(since, one(func(e gw.Event) string { return e.Host }))
	calls, alarms := 0, 0
	for _, h := range byHost {
		calls += h.Calls
		alarms += h.Alarms
	}

	s.mu.Lock()
	rev := s.st.Rev
	// Every project and secret in the bundle gets a switch, even with no traffic yet.
	if s.bundle != nil {
		for _, p := range s.bundle.Projects {
			if !slices.ContainsFunc(byProject, func(r Row) bool { return r.Key == p.Name }) {
				byProject = append(byProject, Row{Key: p.Name})
			}
		}
		for _, sec := range s.bundle.Secrets {
			if !slices.ContainsFunc(bySecret, func(r Row) bool { return r.Key == sec.Name }) {
				bySecret = append(bySecret, Row{Key: sec.Name})
			}
		}
	}
	var tokens []tokenRow
	live := 0
	for i := len(s.st.Tokens) - 1; i >= 0; i-- {
		t := s.st.Tokens[i]
		if time.Now().After(t.Expires) {
			continue
		}
		_, revoked := rev.Tokens[t.ID]
		if !revoked {
			live++
		}
		tokens = append(tokens, tokenRow{Rec: t, Revoked: revoked})
	}
	s.mu.Unlock()
	for _, b := range rev.Boxes { // switched-off boxes stay visible so they can be turned back on
		if !slices.ContainsFunc(byBox, func(r Row) bool { return r.Key == b }) {
			byBox = append(byBox, Row{Key: b})
		}
	}
	wrap := func(kind string, rows []Row, off []string) []switchRow {
		out := make([]switchRow, len(rows))
		for i, r := range rows {
			out[i] = switchRow{Kind: kind, Row: r, Off: slices.Contains(off, r.Key)}
		}
		return out
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'")
	err := page.Execute(w, map[string]any{
		"Who": who(r), "Version": version, "WebAdmin": s.WebAdmin(), "Flash": r.URL.Query().Get("msg"),
		"Calls": calls, "Alarms": alarms, "Nodes": nodes, "HealthyNodes": healthy, "LiveTokens": live,
		"Projects": wrap("project", byProject, rev.Projects), "Boxes": wrap("box", byBox, rev.Boxes),
		"Secrets": wrap("secret", bySecret, rev.Secrets), "Hosts": byHost, "Tokens": tokens,
		"Events": s.events.recent(100),
	})
	if err != nil {
		s.cfg.Log.Warn("dashboard", "err", err)
	}
}

func (s *Server) uiAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "revoke" && action != "restore" {
		http.NotFound(w, r)
		return
	}
	req := RevokeRequest{Kind: r.FormValue("kind"), Value: r.FormValue("value")}
	msg := fmt.Sprintf("%s %s: done.", req.Kind, req.Value)
	if action == "revoke" {
		msg = fmt.Sprintf("%s %s switched off.", req.Kind, req.Value)
	}
	if err := s.Revoke(req, action == "revoke"); err != nil {
		msg = "Failed: " + err.Error()
	} else {
		s.cfg.Log.Info("revocation changed", "kind", req.Kind, "value", req.Value, "action", action, "by", who(r))
	}
	http.Redirect(w, r, "/?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}
