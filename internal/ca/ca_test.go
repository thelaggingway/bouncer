package ca

import (
	"crypto/x509"
	"encoding/pem"
	"slices"
	"testing"
)

func TestNameConstrainedRoot(t *testing.T) {
	certPEM, keyPEM, err := NewRoot("test", []string{"api.github.com", "*.search.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	root := a.Cert
	if !root.IsCA || !root.MaxPathLenZero || !root.PermittedDNSDomainsCritical {
		t.Fatal("root is missing CA, path length or critical name constraints")
	}
	if !slices.Equal(root.PermittedDNSDomains, []string{"api.github.com", "search.test"}) {
		t.Fatalf("permitted = %v", root.PermittedDNSDomains)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	verify := func(host string) error {
		leaf, err := a.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool})
		return err
	}
	for _, ok := range []string{"api.github.com", "agent.search.test", "search.test"} {
		if err := verify(ok); err != nil {
			t.Errorf("%s should verify: %v", ok, err)
		}
	}
	// The CA key can sign anything; the constraint is what makes clients refuse.
	for _, bad := range []string{"accounts.google.com", "evilgithub.com", "github.com"} {
		if err := verify(bad); err == nil {
			t.Errorf("%s verified under a CA constrained to the secret hosts", bad)
		}
	}
	if b, _ := pem.Decode(keyPEM); b == nil || b.Type != "PRIVATE KEY" {
		t.Fatal("key PEM is not PKCS#8")
	}
}

func TestEnsureHostsExpandsWithoutBreakingOldTrust(t *testing.T) {
	certPEM, keyPEM, err := NewRoot("test", []string{"api.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	oldPool := x509.NewCertPool()
	oldPool.AppendCertsFromPEM(a.CertPEM())

	// Already covered: no-op.
	updated, err := a.EnsureHosts([]string{"api.github.com"})
	if err != nil || updated {
		t.Fatalf("already-covered EnsureHosts = (%v, %v), want (false, nil)", updated, err)
	}

	// Add a new host: re-signs root with same key.
	updated, err = a.EnsureHosts([]string{"api.github.com", "api.neuralwatt.com"})
	if err != nil || !updated {
		t.Fatalf("expanded EnsureHosts = (%v, %v), want (true, nil)", updated, err)
	}
	newPool := x509.NewCertPool()
	if !newPool.AppendCertsFromPEM(a.CertPEM()) {
		t.Fatal("updated CertPEM invalid")
	}

	// Old boxes still verify old domains with the old CA cert!
	oldLeaf, err := a.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: oldPool}); err != nil {
		t.Fatalf("old box failed to verify existing host after CA update: %v", err)
	}

	// New boxes verify both old and new domains.
	newLeaf, err := a.Leaf("api.neuralwatt.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.neuralwatt.com", Roots: newPool}); err != nil {
		t.Fatalf("new box failed to verify added host: %v", err)
	}
	if _, err := newLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.neuralwatt.com", Roots: oldPool}); err == nil {
		t.Fatal("old CA unexpectedly verified a newly added host")
	}
}
