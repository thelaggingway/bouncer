package gw

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestBundleSignature(t *testing.T) {
	_, admin, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	b := &Bundle{Version: 7, Projects: []Project{{Name: "project-a", Secrets: []string{"GH_TOKEN"}}}}
	s, err := SignBundle(admin, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenBundle(s, admin.Public().(ed25519.PublicKey))
	if err != nil || got.Version != 7 || got.Project("project-a") == nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if _, err := OpenBundle(s, other.Public().(ed25519.PublicKey)); !errors.Is(err, ErrSignature) {
		t.Fatalf("bundle accepted under the wrong admin key: %v", err)
	}
	tampered := *s
	tampered.Payload = []byte(string(s.Payload[:len(s.Payload)-1]) + " }")
	if _, err := OpenBundle(&tampered, admin.Public().(ed25519.PublicKey)); !errors.Is(err, ErrSignature) {
		t.Fatal("tampered bundle accepted")
	}
	// A revocation list signed by the admin key is a different document: the
	// domain separation must stop it verifying as a bundle and vice versa.
	r, _ := SignRevocations(admin, &Revocations{Seq: 1})
	if _, err := OpenBundle(r, admin.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("revocation list accepted as a bundle")
	}
}

func TestTokens(t *testing.T) {
	_, control, _ := ed25519.GenerateKey(rand.Reader)
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	b := &Bundle{ControlKeys: []ControlKey{{PublicKey: control.Public().(ed25519.PublicKey), Projects: []string{"project-a"}, MaxTTL: 3600}}}
	now := time.Now()
	mint := func(k ed25519.PrivateKey, project string, iat, exp time.Time) string {
		tok, err := MintToken(k, Claims{ID: NewTokenID(), Project: project, Box: "b1", IssuedAt: iat.Unix(), Expires: exp.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	good := mint(control, "project-a", now, now.Add(time.Hour))
	if c, err := ParseToken(good, b, now); err != nil || c.Project != "project-a" || c.Box != "b1" {
		t.Fatalf("good token: %v", err)
	}
	cases := map[string]string{
		"expired":                mint(control, "project-a", now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"ttl above key's limit":  mint(control, "project-a", now, now.Add(2*time.Hour)),
		"project not allowed":    mint(control, "project-b", now, now.Add(time.Hour)),
		"signed by unknown key":  mint(rogue, "default", now, now.Add(time.Hour)),
		"issued in the future":   mint(control, "project-a", now.Add(time.Hour), now.Add(90*time.Minute)),
		"garbage":                "gwt1.notbase64!.x",
		"placeholder, not token": "gw_ph_GH_TOKEN",
	}
	for name, tok := range cases {
		if _, err := ParseToken(tok, b, now); !errors.Is(err, ErrToken) {
			t.Errorf("%s: accepted", name)
		}
	}
	// Flipping a claim invalidates the signature.
	forged := TokenPrefix + b64url.EncodeToString([]byte(`{"id":"t_x","p":"project-a","b":"b1","iat":1,"exp":99999999999}`)) +
		good[len(good)-87:]
	if _, err := ParseToken(forged, b, now); err == nil {
		t.Error("forged claims accepted")
	}
}

func TestPlaceholderAndMarkers(t *testing.T) {
	cases := map[[2]string]string{
		{"GH_TOKEN", ""}:                "gw_ph_GH_TOKEN",
		{"BILLING_API_KEY", "sk_live_"}: "sk_live_gwph_BILLING_API_KEY",
		{"TRAINING_API_KEY", "trn-"}:    "trn-gwph_TRAINING_API_KEY",
	}
	for in, want := range cases {
		got := Placeholder(in[0], in[1])
		if got != want {
			t.Errorf("Placeholder(%q,%q) = %q, want %q", in[0], in[1], got, want)
		}
		m := MarkerRE.FindStringSubmatch("Bearer " + got + "&x=1")
		if m == nil || m[1] != in[0] {
			t.Errorf("marker regex did not find %s in %q: %v", in[0], got, m)
		}
	}
}

func TestHostMatches(t *testing.T) {
	pats := []string{"api.github.com", "*.search.test"}
	for host, want := range map[string]bool{
		"api.github.com": true, "API.GitHub.com.": true, "search.test": true, "agent.search.test": true,
		"evilgithub.com": false, "api.github.com.evil.net": false, "github.com": false,
		"evilsearch.test": false, "search.test.evil.net": false,
	} {
		if got := HostMatches(host, pats); got != want {
			t.Errorf("HostMatches(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestSealRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateNodeKey()
	otherPub, otherPriv, _ := GenerateNodeKey()
	s, err := Seal([]byte("value-123456"), pub)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := Unseal(s, pub, priv); err != nil || string(v) != "value-123456" {
		t.Fatalf("unseal: %v", err)
	}
	if _, err := Unseal(s, otherPub, otherPriv); err == nil {
		t.Fatal("another node unsealed the value")
	}
}
