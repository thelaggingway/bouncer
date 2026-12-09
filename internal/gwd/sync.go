package gwd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// Run keeps the node in sync with the control plane and ships audit events
// until ctx ends. Both bundle and revocations are long-polled: the control
// plane answers at once when something changes, otherwise after ~25 s, so a
// revocation reaches every connected node within one network round trip.
// When the control plane is unreachable the node keeps enforcing the last
// verified state (from memory or the encrypted cache).
// Run returns only after every goroutine it started has stopped, including
// the audit shipper's final flush, so an embedding app can shut down cleanly.
func (n *Node) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { n.audit.run(ctx) })
	wg.Go(func() { n.expiryLoop(ctx) })
	if n.cfg.ControlURL == "" {
		<-ctx.Done()
		return
	}
	wg.Go(func() { n.loop(ctx, n.syncRevocations) })
	n.loop(ctx, n.syncBundle)
}

func (n *Node) loop(ctx context.Context, step func(context.Context) error) {
	backoff := time.Second
	for ctx.Err() == nil {
		if err := step(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			n.cfg.Log.Debug("sync", "err", err)
			n.Metrics.Set("gw_control_plane_up", 0)
			// Jittered backoff up to the poll interval, so a recovering control
			// plane is not stampeded by every node at once.
			sleep(ctx, backoff/2+rand.N(backoff/2+1))
			backoff = min(backoff*2, n.cfg.PollInterval)
			continue
		}
		n.Metrics.Set("gw_control_plane_up", 1)
		backoff = time.Second
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// fetch GETs a signed document; it returns nil on 304 (nothing new).
func (n *Node) fetch(ctx context.Context, path string) (*gw.Signed, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", n.cfg.ControlURL+path, nil)
	req.Header.Set("Authorization", "Bearer "+n.cfg.NodeToken)
	resp, err := n.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
		var s gw.Signed
		if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
			return nil, err
		}
		return &s, nil
	}
	return nil, fmt.Errorf("control plane %s: %s", path, resp.Status)
}

func (n *Node) versions() (bundle, rev int64) {
	if st := n.State(); st != nil {
		return st.Bundle.Version, st.Rev.Seq
	}
	return 0, 0
}

func (n *Node) syncBundle(ctx context.Context) error {
	v, r := n.versions()
	s, err := n.fetch(ctx, fmt.Sprintf("/v1/node/bundle?have=%d&rev=%d&wait=25", v, r))
	if err != nil || s == nil {
		return err
	}
	return n.ApplyBundle(s)
}

func (n *Node) syncRevocations(ctx context.Context) error {
	if n.State() == nil {
		sleep(ctx, time.Second)
		return nil
	}
	_, r := n.versions()
	s, err := n.fetch(ctx, fmt.Sprintf("/v1/node/revocations?after=%d&wait=25", r))
	if err != nil || s == nil {
		return err
	}
	if err := n.ApplyRevocations(s); err != nil {
		if errors.Is(err, gw.ErrSignature) {
			// Possibly signed by a control key from a bundle we have not
			// fetched yet; pick it up and retry on the next round.
			return errors.Join(err, n.syncBundle(ctx))
		}
		return err
	}
	return nil
}

// expiryLoop closes tunnels whose tokens expired since they were opened.
func (n *Node) expiryLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if st := n.State(); st != nil {
				n.sweep(st)
			}
		}
	}
}
