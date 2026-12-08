package cp

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

const (
	ringSize = 50000
	keepDays = 30
)

// eventLog appends audit events to one JSON-lines file per day (kept 30
// days) and holds the most recent ones in memory for the dashboard.
type eventLog struct {
	dir  string
	mu   sync.Mutex
	ring []gw.Event
	day  string
	f    *os.File
}

func openEventLog(dir string) (*eventLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &eventLog{dir: dir}
	l.prune()
	// Warm the ring from today's and yesterday's files so a restart keeps the dashboard useful.
	for _, d := range []time.Time{time.Now().UTC().AddDate(0, 0, -1), time.Now().UTC()} {
		f, err := os.Open(l.path(d.Format("2006-01-02")))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e gw.Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				cleanAuditEvent(&e)
				l.push(e)
			}
		}
		f.Close()
	}
	return l, nil
}

func (l *eventLog) path(day string) string { return filepath.Join(l.dir, "events-"+day+".jsonl") }

func (l *eventLog) push(e gw.Event) {
	if len(l.ring) >= ringSize {
		l.ring = l.ring[len(l.ring)-ringSize/2:]
	}
	l.ring = append(l.ring, e)
}

func (l *eventLog) add(batch []gw.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	day := time.Now().UTC().Format("2006-01-02")
	if day != l.day || l.f == nil {
		if l.f != nil {
			l.f.Close()
		}
		f, err := os.OpenFile(l.path(day), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		l.f, l.day = f, day
		l.prune()
	}
	w := bufio.NewWriter(l.f)
	enc := json.NewEncoder(w)
	for _, e := range batch {
		l.push(e)
		enc.Encode(e)
	}
	return w.Flush()
}

func (l *eventLog) prune() {
	cut := time.Now().UTC().AddDate(0, 0, -keepDays).Format("2006-01-02")
	files, _ := filepath.Glob(filepath.Join(l.dir, "events-*.jsonl"))
	for _, f := range files {
		day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "events-"), ".jsonl")
		if day < cut {
			os.Remove(f)
		}
	}
}

// recent returns the newest n events, newest first.
func (l *eventLog) recent(n int) []gw.Event {
	return l.matching(n, func(gw.Event) bool { return true })
}

func (l *eventLog) matching(n int, match func(gw.Event) bool) []gw.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]gw.Event, 0, min(n, len(l.ring)))
	for i := len(l.ring) - 1; i >= 0 && len(out) < n; i-- {
		if e := l.ring[i]; match(e) {
			out = append(out, e)
		}
	}
	return out
}

func isAlarm(e gw.Event) bool { return e.Kind == "stray" || e.Alarm() }

// Raw paths and notes can contain credentials even on non-alarm events.
// Retain only the structured secret name from known alarm messages.
func cleanAuditEvent(e *gw.Event) {
	var name string
	switch e.Kind {
	case "leak":
		if rest, ok := strings.CutPrefix(e.Note, "real value of "); ok {
			if secret, ok := strings.CutSuffix(rest, " sent by a box"); ok {
				name = secret
			}
		}
	case "canary":
		if secret, ok := strings.CutPrefix(e.Note, "canary "); ok {
			name = secret
		}
	}
	e.Path, e.Note = "", ""
	if len(e.Secrets) == 0 && gw.NameRE.MatchString(name) {
		e.Secrets = []string{name}
	}
}

func (s *Server) eventsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	data := struct {
		Project, Box, Secret, Host, Kind string
		Alarms, More                     bool
		Kinds                            []string
		Events                           []gw.Event
		Stray                            []Row
	}{Project: strings.TrimSpace(q.Get("project")), Box: strings.TrimSpace(q.Get("box")),
		Secret: strings.ToUpper(strings.TrimSpace(q.Get("secret"))), Host: strings.TrimSpace(q.Get("host")), Kind: q.Get("kind"),
		Alarms: q.Get("alarms") == "1", Kinds: []string{"swap", "pass", "tunnel", "auth", "stray", "leak", "canary", "denied", "error"}}
	const limit = 200
	data.Events = s.events.matching(limit+1, func(e gw.Event) bool {
		return (data.Project == "" || data.Project == e.Project) && (data.Box == "" || data.Box == e.Box) &&
			(data.Secret == "" || slices.Contains(e.Secrets, data.Secret) || slices.Contains(e.Stray, data.Secret)) &&
			(data.Host == "" || strings.EqualFold(data.Host, e.Host)) &&
			(data.Kind == "" || data.Kind == e.Kind || (data.Kind == "stray" && len(e.Stray) > 0)) &&
			(!data.Alarms || isAlarm(e))
	})
	data.More = len(data.Events) > limit
	if data.More {
		data.Events = data.Events[:limit]
	}
	counts := map[string]Row{}
	for _, e := range data.Events {
		if e.Host != "" && (len(e.Stray) != 0 || e.Kind == "stray") {
			x := counts[e.Host]
			x.Key, x.Calls, x.Last = e.Host, x.Calls+1, latest(x.Last, e.TS)
			counts[e.Host] = x
		}
	}
	for _, row := range counts {
		data.Stray = append(data.Stray, row)
	}
	sort.Slice(data.Stray, func(i, j int) bool {
		a, b := data.Stray[i], data.Stray[j]
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		return a.Key < b.Key
	})
	s.render(w, r, "events", "Events", data)
}

func latest(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// Row is one aggregated line on the dashboard.
type Row struct {
	Key      string
	Calls    int
	Errors   int // status ≥ 400 or kind error
	Alarms   int
	P50, P95 float64
	Last     time.Time
}

// summary aggregates the last window of events by a key function.
func (l *eventLog) summary(since time.Time, key func(gw.Event) []string) []Row {
	l.mu.Lock()
	lat := map[string][]float64{}
	rows := map[string]*Row{}
	for _, e := range l.ring {
		if e.TS.Before(since) {
			continue
		}
		for _, k := range key(e) {
			r := rows[k]
			if r == nil {
				r = &Row{Key: k}
				rows[k] = r
			}
			r.Calls++
			if e.Status >= 400 || e.Kind == "error" {
				r.Errors++
			}
			if isAlarm(e) {
				r.Alarms++
			}
			if e.TS.After(r.Last) {
				r.Last = e.TS
			}
			if e.Mode != "tunnel" {
				lat[k] = append(lat[k], e.LatencyMS)
			}
		}
	}
	l.mu.Unlock()
	out := make([]Row, 0, len(rows))
	for k, r := range rows {
		if ls := lat[k]; len(ls) > 0 {
			sort.Float64s(ls)
			r.P50, r.P95 = ls[len(ls)/2], ls[min(len(ls)-1, len(ls)*95/100)]
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		return out[i].Key < out[j].Key
	})
	return out
}
