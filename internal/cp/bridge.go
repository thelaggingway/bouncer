package cp

import (
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/thelaggingway/bouncer/internal/gw"
)

// Bridge makes a Server a local stand-in for a remote, ciphertext-only
// control plane (Bouncer Desktop's Zero-Trust mode). The local Server holds
// the admin signing key and serves the full web admin; every bundle it signs
// goes to Publish, and minting, extending and revoking go to the remote,
// which holds the control key. Mirror keeps the pages current.
type Bridge interface {
	// ControlKey is the remote control plane's public key, used to create
	// a bundle and to show a folder's maximum TTL.
	ControlKey() ed25519.PublicKey
	// Publish stores a newly signed bundle remotely. Edit keeps the local
	// copy only when Publish succeeds.
	Publish(signed *gw.Signed, b *gw.Bundle) error
	Mint(req MintRequest) (string, TokenRecord, error)
	Extend(id string, add time.Duration) (TokenRecord, error)
	Revoke(req RevokeRequest, on bool) error
}

// MirrorState is what a bridge copies from the remote control plane.
type MirrorState struct {
	Tokens []TokenRecord
	Rev    gw.Revocations
	Nodes  []NodeStatus
	Events []gw.Event // newest first, as /v1/admin/events returns them
}

// Mirror replaces the tokens, revocations, node health and recent events
// shown by the pages. It is meant for bridges; nothing is persisted.
func (s *Server) Mirror(m MirrorState) {
	s.mu.Lock()
	s.st.Tokens, s.st.Rev = slices.Clone(m.Tokens), m.Rev
	s.seen = map[string]nodeSeen{}
	for _, n := range m.Nodes {
		s.seen[n.ID] = nodeSeen{At: n.LastSeen, Version: n.Version}
	}
	s.mu.Unlock()
	ring := slices.Clone(m.Events)
	slices.Reverse(ring)
	s.events.mu.Lock()
	s.events.ring = ring
	s.events.mu.Unlock()
}

// controlPub is the key this server mints with, or its bridge's.
func (s *Server) controlPub() ed25519.PublicKey {
	if s.cfg.Bridge != nil {
		if k := s.cfg.Bridge.ControlKey(); k != nil {
			return k
		}
		// Unknown: use the bundle's first control key for display.
		if s.bundle != nil && len(s.bundle.ControlKeys) > 0 {
			return s.bundle.ControlKeys[0].PublicKey
		}
		return nil
	}
	return s.cfg.ControlKey.Public().(ed25519.PublicKey)
}

// Close releases the event log file.
func (s *Server) Close() error {
	s.events.mu.Lock()
	defer s.events.mu.Unlock()
	if s.events.f != nil {
		err := s.events.f.Close()
		s.events.f = nil
		return err
	}
	return nil
}
