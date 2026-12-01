package vaultpki

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// VerifyParams is the input of VerifySignedLeaf.
type VerifyParams struct {
	CertificatePEM string
	IssuingCAPEM   string
	// PublicKey is the public key of the CSR that Certhub sent.
	PublicKey crypto.PublicKey
	// DNSNames are the normalized SANs that Certhub requested.
	DNSNames []string
	Now      time.Time
}

// VerifiedChain is a leaf and the intermediate that signed it.
type VerifiedChain struct {
	Leaf         *x509.Certificate
	Intermediate *x509.Certificate
}

// VerifySignedLeaf checks a leaf from the Vault sign API before Certhub stores
// it. Certhub does not have the root, so the intermediate is the trust anchor
// of this check. The check refuses:
//   - an issuing CA that is not a CA, is self-signed (a root), or has no DNS
//     name constraints
//   - a leaf that the intermediate did not sign
//   - a leaf or an intermediate that is not valid now
//   - a leaf whose names differ from the request, or that has IP, URI, or
//     email SANs
//   - a name outside the intermediate's name constraints (for example, a role
//     issuer_ref that points to the intermediate of another domain)
//   - a leaf whose key differs from the CSR key
//   - a leaf with key usage other than DigitalSignature, or extended key usage
//     other than serverAuth
func VerifySignedLeaf(p VerifyParams) (VerifiedChain, error) {
	leaf, err := singleCertificate(p.CertificatePEM, "certificate")
	if err != nil {
		return VerifiedChain{}, err
	}
	intermediate, err := singleCertificate(p.IssuingCAPEM, "issuing CA")
	if err != nil {
		return VerifiedChain{}, err
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}

	if !intermediate.BasicConstraintsValid || !intermediate.IsCA {
		return VerifiedChain{}, errors.New("issuing CA is not a CA certificate")
	}
	if bytes.Equal(intermediate.RawSubject, intermediate.RawIssuer) && intermediate.CheckSignatureFrom(intermediate) == nil {
		return VerifiedChain{}, errors.New("issuing CA is a self-signed root; Certhub stores only the leaf and the intermediate")
	}
	if len(intermediate.PermittedDNSDomains) == 0 {
		return VerifiedChain{}, errors.New("issuing CA has no DNS name constraints")
	}
	if err := leaf.CheckSignatureFrom(intermediate); err != nil {
		return VerifiedChain{}, errors.New("leaf signature does not verify with the issuing CA")
	}
	if leaf.IsCA {
		return VerifiedChain{}, errors.New("leaf is a CA certificate")
	}
	for _, item := range []struct {
		name string
		cert *x509.Certificate
	}{{"leaf", leaf}, {"issuing CA", intermediate}} {
		if now.Before(item.cert.NotBefore) || now.After(item.cert.NotAfter) {
			return VerifiedChain{}, fmt.Errorf("%s is not valid now", item.name)
		}
	}

	if len(leaf.IPAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 {
		return VerifiedChain{}, errors.New("leaf has IP, URI, or email SANs")
	}
	if !sameNames(leaf.DNSNames, p.DNSNames) {
		return VerifiedChain{}, errors.New("leaf DNS names differ from the requested names")
	}
	for _, name := range leaf.DNSNames {
		if !nameInConstraints(name, intermediate) {
			return VerifiedChain{}, fmt.Errorf("leaf name %s is outside the issuing CA name constraints", name)
		}
	}

	leafKey, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || p.PublicKey == nil || !leafKey.Equal(p.PublicKey) {
		return VerifiedChain{}, errors.New("leaf public key differs from the CSR key")
	}

	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		return VerifiedChain{}, errors.New("leaf key usage must be DigitalSignature only")
	}
	if len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return VerifiedChain{}, errors.New("leaf extended key usage must be serverAuth only")
	}

	// Let the standard path validation check the same chain too, with the
	// intermediate as the only trust anchor.
	roots := x509.NewCertPool()
	roots.AddCert(intermediate)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return VerifiedChain{}, fmt.Errorf("leaf does not verify against the issuing CA: %s", cleanMessage(err.Error()))
	}
	return VerifiedChain{Leaf: leaf, Intermediate: intermediate}, nil
}

func singleCertificate(data, what string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(data)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", what)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s must hold exactly one certificate", what)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid certificate", what)
	}
	return cert, nil
}

func sameNames(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	a := make([]string, len(got))
	b := make([]string, len(want))
	for i := range got {
		a[i] = strings.ToLower(got[i])
	}
	for i := range want {
		b[i] = strings.ToLower(want[i])
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// nameInConstraints applies the RFC 5280 DNS name constraint rules of the
// intermediate to one leaf name. A wildcard name is checked as one label below
// its base, because that is what it matches at a client.
func nameInConstraints(name string, ca *x509.Certificate) bool {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "*.") {
		name = "wildcard-label." + strings.TrimPrefix(name, "*.")
	}
	for _, excluded := range ca.ExcludedDNSDomains {
		if domainMatches(name, excluded) {
			return false
		}
	}
	for _, permitted := range ca.PermittedDNSDomains {
		if domainMatches(name, permitted) {
			return true
		}
	}
	return false
}

func domainMatches(name, constraint string) bool {
	constraint = strings.ToLower(constraint)
	if constraint == "" {
		return true
	}
	if strings.HasPrefix(constraint, ".") {
		return strings.HasSuffix(name, constraint)
	}
	return name == constraint || strings.HasSuffix(name, "."+constraint)
}
