// Package ca creates the gateway's name-constrained root CA and mints leaf
// certificates for intercepted hosts on demand.
//
// The root's NameConstraints permit only the secret hosts, so even a stolen
// CA key cannot impersonate any other site to a box that trusts it.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// PermittedDomains maps host patterns to NameConstraints subtrees. An X.509
// DNS constraint "x.com" already covers every subdomain, so "*.x.com" → "x.com".
func PermittedDomains(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "*."))
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

// NewRoot creates a self-signed, name-constrained ECDSA P-256 root valid for
// one year. It returns the PEM certificate and the PEM PKCS#8 key.
func NewRoot(commonName string, hosts []string) (certPEM, keyPEM []byte, err error) {
	permitted := PermittedDomains(hosts)
	if len(permitted) == 0 {
		return nil, nil, errors.New("ca: at least one permitted host is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: commonName, Organization: []string{"bouncer"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.AddDate(1, 0, 0),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted,
		SubjectKeyId:                ski(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func ski(pub crypto.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha1.Sum(der)
	return sum[:]
}

// Authority signs leaf certificates and caches them per host.
type Authority struct {
	Cert    *x509.Certificate
	certPEM []byte
	key     crypto.Signer
	leaf    crypto.Signer // one leaf key for all hosts: cheap, and the leaves are short-lived

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// Load reads a CA from PEM files.
func Load(certFile, keyFile string) (*Authority, error) {
	cp, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	kp, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	return Parse(cp, kp)
}

// Parse builds an Authority from PEM bytes.
func Parse(certPEM, keyPEM []byte) (*Authority, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("ca: bad PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca: key cannot sign")
	}
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, certPEM: slices.Clone(certPEM), key: signer, leaf: leaf, cache: map[string]*tls.Certificate{}}, nil
}

// CertPEM returns the current root CA certificate in PEM format.
func (a *Authority) CertPEM() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.certPEM)
}

// EnsureHosts checks that the root CA's NameConstraints cover every host in
// hosts. If any host is missing, it re-signs the root certificate in memory
// using the SAME CA private key and subject so existing boxes keep verifying
// previously permitted hosts without interruption while new/refreshed boxes
// pick up the expanded host list from /t/<token>/ca.pem.
func (a *Authority) EnsureHosts(hosts []string) (bool, error) {
	want := PermittedDomains(hosts)
	if len(want) == 0 {
		return false, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if hostsCovered(want, a.Cert.PermittedDNSDomains) {
		return false, nil
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     a.Cert.Subject,
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.AddDate(1, 0, 0),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         want,
		SubjectKeyId:                ski(a.key.Public()),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, a.key.Public(), a.key)
	if err != nil {
		return false, fmt.Errorf("ca: update hosts: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, fmt.Errorf("ca: parse updated root: %w", err)
	}
	a.Cert = cert
	a.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	a.cache = map[string]*tls.Certificate{}
	return true, nil
}

func hostsCovered(want, permitted []string) bool {
	for _, w := range want {
		covered := false
		for _, p := range permitted {
			if w == p || strings.HasSuffix(w, "."+p) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// Leaf returns a certificate for host, minting it on first use.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(host)
	a.mu.Lock()
	defer a.mu.Unlock()
	if c := a.cache[host]; c != nil && time.Until(c.Leaf.NotAfter) > 24*time.Hour {
		return c, nil
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, a.leaf.Public(), a.key)
	if err != nil {
		return nil, fmt.Errorf("ca: leaf for %s: %w", host, err)
	}
	leaf, _ := x509.ParseCertificate(der)
	c := &tls.Certificate{Certificate: [][]byte{der, a.Cert.Raw}, PrivateKey: a.leaf, Leaf: leaf}
	a.cache[host] = c
	return c, nil
}
