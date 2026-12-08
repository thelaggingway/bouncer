package gwd

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Metrics is a minimal Prometheus registry (counters, gauges, one histogram
// family), enough for /metrics without pulling in client_golang.
type Metrics struct {
	mu     sync.Mutex
	values map[string]float64 // series ("name{labels}") → value
	hists  map[string]*hist
}

type hist struct {
	counts []uint64
	sum    float64
	n      uint64
}

var buckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}

// NewMetrics creates an empty registry.
func NewMetrics() *Metrics {
	return &Metrics{values: map[string]float64{}, hists: map[string]*hist{}}
}

func series(name string, labels []string) string {
	if len(labels) == 0 {
		return name
	}
	var b strings.Builder
	b.WriteString(name + "{")
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", labels[i], labels[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

// Inc adds one to a counter. labels are name, value pairs.
func (m *Metrics) Inc(name string, labels ...string) { m.Add(name, 1, labels...) }

// Add adds v to a counter.
func (m *Metrics) Add(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.values[series(name, labels)] += v
	m.mu.Unlock()
}

// Set sets a gauge.
func (m *Metrics) Set(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.values[series(name, labels)] = v
	m.mu.Unlock()
}

// Get returns a series value (tests and the dashboard).
func (m *Metrics) Get(name string, labels ...string) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.values[series(name, labels)]
}

// Observe records a histogram sample.
func (m *Metrics) Observe(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := series(name, labels)
	h := m.hists[key]
	if h == nil {
		h = &hist{counts: make([]uint64, len(buckets))}
		m.hists[key] = h
	}
	for i, b := range buckets {
		if v <= b {
			h.counts[i]++
		}
	}
	h.sum += v
	h.n++
}

// ServeHTTP writes the Prometheus text format.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	keys := make([]string, 0, len(m.values))
	for k := range m.values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s %g\n", k, m.values[k])
	}
	hk := make([]string, 0, len(m.hists))
	for k := range m.hists {
		hk = append(hk, k)
	}
	slices.Sort(hk)
	for _, k := range hk {
		h := m.hists[k]
		name, labels, _ := strings.Cut(k, "{")
		labels = strings.TrimSuffix(labels, "}")
		sep := ""
		if labels != "" {
			sep = ","
		}
		for i, b := range buckets {
			fmt.Fprintf(w, "%s_bucket{%s%sle=\"%g\"} %d\n", name, labels, sep, b, h.counts[i])
		}
		fmt.Fprintf(w, "%s_bucket{%s%sle=\"+Inf\"} %d\n", name, labels, sep, h.n)
		fmt.Fprintf(w, "%s_sum{%s} %g\n%s_count{%s} %d\n", name, labels, h.sum, name, labels, h.n)
	}
}
