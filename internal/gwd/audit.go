package gwd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// auditor batches events and ships them to the control plane off the request
// path. When the control plane is unreachable it keeps a bounded backlog and
// drops the oldest events: auditing must never slow or block a request.
type auditor struct {
	n    *Node
	mu   sync.Mutex
	buf  []gw.Event
	kick chan struct{}
}

const auditMax = 20000

func newAuditor(n *Node) *auditor {
	return &auditor{n: n, kick: make(chan struct{}, 1)}
}

func (a *auditor) add(e gw.Event) {
	a.mu.Lock()
	if len(a.buf) >= auditMax {
		a.buf = a.buf[1:]
		a.n.Metrics.Inc("gw_audit_dropped_total")
	}
	a.buf = append(a.buf, e)
	full := len(a.buf) >= 500
	a.mu.Unlock()
	if full || e.Alarm() { // alarms go out at once
		select {
		case a.kick <- struct{}{}:
		default:
		}
	}
}

// Drain returns and clears pending events (tests, and runs without a control plane).
func (a *auditor) drain() []gw.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.buf
	a.buf = nil
	return out
}

func (a *auditor) run(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.flush(context.Background())
			return
		case <-t.C:
		case <-a.kick:
		}
		a.flush(ctx)
	}
}

func (a *auditor) flush(ctx context.Context) {
	batch := a.drain()
	if len(batch) == 0 || a.n.cfg.ControlURL == "" {
		return
	}
	body, _ := json.Marshal(batch)
	req, _ := http.NewRequestWithContext(ctx, "POST", a.n.cfg.ControlURL+"/v1/node/events", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+a.n.cfg.NodeToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.n.client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode < 300 {
			a.n.Metrics.Add("gw_audit_shipped_total", float64(len(batch)))
			return
		}
	}
	// Put the batch back in front of anything that arrived meanwhile.
	a.mu.Lock()
	a.buf = append(batch, a.buf...)
	if over := len(a.buf) - auditMax; over > 0 {
		a.buf = a.buf[over:]
		a.n.Metrics.Add("gw_audit_dropped_total", float64(over))
	}
	a.mu.Unlock()
	a.n.Metrics.Inc("gw_audit_ship_errors_total")
}

// Events drains the pending audit events.
func (n *Node) Events() []gw.Event { return n.audit.drain() }
