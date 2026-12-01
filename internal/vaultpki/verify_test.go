package vaultpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

var serialCounter int64 = 100

func nextSerial() *big.Int {
	serialCounter++
	return big.NewInt(serialCounter)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, template, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, string) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newRoot(t *testing.T) testCA {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "Torob App Root CA", Organization: []string{"Torob"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, pemText := sign(t, template, template, &key.PublicKey, key)
	return testCA{cert: cert, key: key, pem: pemText}
}

func newIntermediate(t *testing.T, root testCA, permitted []string, mutate func(*x509.Certificate)) testCA {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "Torob App Intermediate " + strings.Join(permitted, ","), Organization: []string{"Torob"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(3 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted,
		ExcludedIPRanges:            []*net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}},
	}
	if mutate != nil {
		mutate(template)
	}
	cert, pemText := sign(t, template, root.cert, &key.PublicKey, root.key)
	return testCA{cert: cert, key: key, pem: pemText}
}

type leafOptions struct {
	names    []string
	ips      []net.IP
	usage    x509.KeyUsage
	ext      []x509.ExtKeyUsage
	key      *ecdsa.PrivateKey
	notAfter time.Time
}

func newLeaf(t *testing.T, ca testCA, opts leafOptions) string {
	t.Helper()
	if opts.usage == 0 {
		opts.usage = x509.KeyUsageDigitalSignature
	}
	if opts.ext == nil {
		opts.ext = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if opts.notAfter.IsZero() {
		opts.notAfter = time.Now().Add(30 * 24 * time.Hour)
	}
	template := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: opts.names[0]},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: opts.notAfter,
		KeyUsage: opts.usage, ExtKeyUsage: opts.ext,
		DNSNames: opts.names, IPAddresses: opts.ips,
	}
	_, pemText := sign(t, template, ca.cert, &opts.key.PublicKey, ca.key)
	return pemText
}

func TestVerifySignedLeafAcceptsTheDesignChain(t *testing.T) {
	root := newRoot(t)
	intermediate := newIntermediate(t, root, []string{"torob-app.ir"}, nil)
	key := newKey(t)
	names := []string{"*.torob-app.ir", "api.torob-app.ir"}
	leafPEM := newLeaf(t, intermediate, leafOptions{names: names, key: key})
	chain, err := VerifySignedLeaf(VerifyParams{CertificatePEM: leafPEM, IssuingCAPEM: intermediate.pem, PublicKey: &key.PublicKey, DNSNames: []string{"api.torob-app.ir", "*.torob-app.ir"}})
	if err != nil {
		t.Fatal(err)
	}
	if chain.Intermediate.Subject.CommonName != intermediate.cert.Subject.CommonName || chain.Leaf.DNSNames[0] != names[0] {
		t.Fatalf("chain = %#v", chain)
	}
}

func TestVerifySignedLeafRefusesBadChains(t *testing.T) {
	root := newRoot(t)
	appIntermediate := newIntermediate(t, root, []string{"torob-app.ir"}, nil)
	otherIntermediate := newIntermediate(t, root, []string{"trob.ir"}, nil)
	noConstraints := newIntermediate(t, root, nil, nil)
	key := newKey(t)
	otherKey := newKey(t)
	names := []string{"api.torob-app.ir"}

	for _, tt := range []struct {
		name      string
		leafPEM   string
		caPEM     string
		publicKey crypto.PublicKey
		requested []string
		want      string
	}{
		{
			name:    "role points to the intermediate of another domain",
			leafPEM: newLeaf(t, otherIntermediate, leafOptions{names: names, key: key}), caPEM: otherIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "outside the issuing CA name constraints",
		},
		{
			name:    "client auth extended key usage",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key, ext: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "serverAuth only",
		},
		{
			name:    "key encipherment usage",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key, usage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "DigitalSignature only",
		},
		{
			name:    "self-signed issuing CA",
			leafPEM: newLeaf(t, root, leafOptions{names: names, key: key}), caPEM: root.pem,
			publicKey: &key.PublicKey, requested: names, want: "self-signed root",
		},
		{
			name:    "issuing CA without name constraints",
			leafPEM: newLeaf(t, noConstraints, leafOptions{names: names, key: key}), caPEM: noConstraints.pem,
			publicKey: &key.PublicKey, requested: names, want: "no DNS name constraints",
		},
		{
			name:    "leaf signed by another intermediate",
			leafPEM: newLeaf(t, otherIntermediate, leafOptions{names: names, key: key}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "signature does not verify",
		},
		{
			name:    "key differs from the CSR key",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key}), caPEM: appIntermediate.pem,
			publicKey: &otherKey.PublicKey, requested: names, want: "public key differs",
		},
		{
			name:    "names differ from the request",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: []string{"api.torob-app.ir", "extra.torob-app.ir"}, key: key}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "differ from the requested names",
		},
		{
			name:    "IP SAN",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key, ips: []net.IP{net.ParseIP("203.0.113.10")}}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "IP, URI, or email SANs",
		},
		{
			name:    "expired leaf",
			leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key, notAfter: time.Now().Add(-time.Second)}), caPEM: appIntermediate.pem,
			publicKey: &key.PublicKey, requested: names, want: "leaf is not valid now",
		},
		{
			name: "two certificates in the issuing CA field", leafPEM: newLeaf(t, appIntermediate, leafOptions{names: names, key: key}), caPEM: appIntermediate.pem + root.pem,
			publicKey: &key.PublicKey, requested: names, want: "exactly one certificate",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifySignedLeaf(VerifyParams{CertificatePEM: tt.leafPEM, IssuingCAPEM: tt.caPEM, PublicKey: tt.publicKey, DNSNames: tt.requested})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestNameInConstraints(t *testing.T) {
	root := newRoot(t)
	ca := newIntermediate(t, root, []string{"app1.torob.ir", ".sub.example.com"}, func(c *x509.Certificate) {
		c.ExcludedDNSDomains = []string{"blocked.app1.torob.ir"}
	})
	for name, want := range map[string]bool{
		"app1.torob.ir":           true,
		"hello.app1.torob.ir":     true,
		"*.app1.torob.ir":         true,
		"torob.ir":                false,
		"xapp1.torob.ir":          false,
		"blocked.app1.torob.ir":   false,
		"a.blocked.app1.torob.ir": false,
		"sub.example.com":         false,
		"a.sub.example.com":       true,
	} {
		if got := nameInConstraints(name, ca.cert); got != want {
			t.Fatalf("nameInConstraints(%q) = %v, want %v", name, got, want)
		}
	}
}
