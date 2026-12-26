package workers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/certificates"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/vaultpki"
)

const (
	vaultTestIssuerID = "62345678-1234-4234-9234-123456789abc"
	vaultTestSecretID = "secret-id-WORKER-CANARY"
)

// fakeVaultPKI signs CSRs with a test intermediate, like the Vault sign API.
type fakeVaultPKI struct {
	intermediate *x509.Certificate
	key          *ecdsa.PrivateKey
	loginErr     error
	signErr      error
	revokeErr    error
	mutateLeaf   func(*x509.Certificate)
	logins       []vaultpki.Credentials
	signs        []vaultpki.SignRequest
	revoked      []string
	revokedSelf  int
}

func (f *fakeVaultPKI) Login(_ context.Context, _ string, _ string, creds vaultpki.Credentials) (vaultpki.Token, error) {
	f.logins = append(f.logins, creds)
	return vaultpki.Token{}, f.loginErr
}

func (f *fakeVaultPKI) Sign(_ context.Context, req vaultpki.SignRequest) (vaultpki.SignResult, error) {
	f.signs = append(f.signs, req)
	if f.signErr != nil {
		return vaultpki.SignResult{}, f.signErr
	}
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return vaultpki.SignResult{}, errors.New("csr is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return vaultpki.SignResult{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x1767),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if f.mutateLeaf != nil {
		f.mutateLeaf(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, f.intermediate, csr.PublicKey, f.key)
	if err != nil {
		return vaultpki.SignResult{}, err
	}
	return vaultpki.SignResult{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		IssuingCAPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.intermediate.Raw})),
		SerialNumber:   "17:67",
	}, nil
}

func (f *fakeVaultPKI) Revoke(_ context.Context, _ string, _ vaultpki.Token, _ string, serial string) error {
	f.revoked = append(f.revoked, serial)
	return f.revokeErr
}

func (f *fakeVaultPKI) RevokeSelf(context.Context, string, vaultpki.Token) error {
	f.revokedSelf++
	return nil
}

// newVaultIntermediate makes a root and a name-constrained intermediate, as
// in the PKI design.
func newVaultIntermediate(t *testing.T, permitted string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Example Intermediate " + permitted},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{permitted},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return intermediate, key
}

func configureVaultIssuance(t *testing.T, fixture *issuanceWorkerFixture, permitted string) {
	t.Helper()
	sealed, err := issuerdomain.SealVaultCredentials(fixture.service.KeySet, vaultTestIssuerID, vaultpki.Credentials{RoleID: "role-id", SecretID: vaultTestSecretID})
	if err != nil {
		t.Fatal(err)
	}
	fixture.service.Issuers = fakeIssuerStore{
		issuer: issuerdomain.Issuer{
			ID:     vaultTestIssuerID,
			Type:   issuerdomain.TypeVault,
			Status: issuerdomain.StatusActive,
			Vault:  &issuerdomain.VaultConfig{Address: "https://vault.example.com:8443", Mount: "pki-intermediates", Role: "leaf-app-example-com", AuthMount: "approle"},
		},
		vaultAuth: sealed,
	}
	fixture.vault.intermediate, fixture.vault.key = newVaultIntermediate(t, permitted)
	fixture.store.claimJob = fixture.job
	fixture.store.claimJob.Status = certificates.JobStatusRunning
	fixture.store.cert = certificates.Certificate{
		ID:             fixture.job.CertificateID,
		IssuerID:       vaultTestIssuerID,
		Status:         certificates.StatusPending,
		KeyType:        certificates.KeyTypeECDSAP256,
		NormalizedSANs: []string{"*.app.example.com", "api.app.example.com"},
	}
	fixture.store.version = fixture.version
}

func TestVaultIssuanceStoresLeafAndIntermediateWithoutACMEOrDNS(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureVaultIssuance(t, &fixture, "app.example.com")
	job, processed, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if err != nil || !processed {
		t.Fatalf("processed=%v err=%v failures=%#v", processed, err, fixture.store.failJobCalls)
	}
	if job.Status != certificates.JobStatusSucceeded || fixture.store.version.Status != certificates.VersionStatusValid {
		t.Fatalf("job=%s version=%s", job.Status, fixture.store.version.Status)
	}
	if len(fixture.vault.logins) != 1 || fixture.vault.logins[0].SecretID != vaultTestSecretID || fixture.vault.revokedSelf != 1 {
		t.Fatalf("logins=%d revoke-self=%d", len(fixture.vault.logins), fixture.vault.revokedSelf)
	}
	sign := fixture.vault.signs[0]
	if sign.Mount != "pki-intermediates" || sign.Role != "leaf-app-example-com" || sign.CommonName != "*.app.example.com" || strings.Join(sign.AltNames, ",") != "*.app.example.com,api.app.example.com" {
		t.Fatalf("sign request = %+v", sign)
	}
	stored := fixture.store.storeMaterialCalls[0]
	chain := parseTestPEMCertificates(t, stored.ChainPEM)
	if len(chain) != 1 || chain[0].Subject.CommonName != "Example Intermediate app.example.com" {
		t.Fatalf("chain must be the intermediate only: %#v", chain)
	}
	if stored.FullchainPEM != stored.CertPEM+stored.ChainPEM {
		t.Fatal("fullchain must be the leaf followed by the intermediate")
	}
	if stored.ACMEOrderURL != nil || stored.CertificateURL != nil {
		t.Fatalf("vault material has ACME URLs: %v %v", stored.ACMEOrderURL, stored.CertificateURL)
	}
	if fixture.order.finalizeCalls != 0 || fixture.order.waitOrderCalls != 0 || len(fixture.store.records) != 0 {
		t.Fatalf("vault issuance used ACME or DNS: finalize=%d wait=%d records=%d", fixture.order.finalizeCalls, fixture.order.waitOrderCalls, len(fixture.store.records))
	}
	assertRecordedIssuanceEvent(t, fixture.store.events, "vault_certificate_signed")
	assertRecordedIssuanceEvent(t, fixture.store.events, "certificate_material_stored")
	for _, event := range fixture.store.events {
		if strings.Contains(string(event.Metadata), vaultTestSecretID) {
			t.Fatalf("event %s leaks the secret_id", event.EventType)
		}
	}
}

func TestVaultIssuanceRefusesBadChainsWithoutRetry(t *testing.T) {
	for name, tt := range map[string]struct {
		permitted string
		mutate    func(*x509.Certificate)
	}{
		"intermediate of another domain": {permitted: "trob.ir"},
		"client auth leaf": {permitted: "app.example.com", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		}},
		"key encipherment leaf": {permitted: "app.example.com", mutate: func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		}},
		"extra name": {permitted: "app.example.com", mutate: func(c *x509.Certificate) {
			c.DNSNames = append(c.DNSNames, "extra.app.example.com")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureVaultIssuance(t, &fixture, tt.permitted)
			fixture.vault.mutateLeaf = tt.mutate
			_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
			if len(fixture.store.storeMaterialCalls) != 0 {
				t.Fatal("a bad chain was stored")
			}
			if len(fixture.store.failJobCalls) != 1 || fixture.store.failJobCalls[0].FailureCode != "vault_certificate_invalid" || fixture.store.failJobCalls[0].Retryable {
				t.Fatalf("fail job calls = %#v", fixture.store.failJobCalls)
			}
		})
	}
}

func TestVaultIssuanceClassifiesVaultErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		loginErr  error
		signErr   error
		code      string
		retryable bool
	}{
		"sealed vault":       {loginErr: &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: http.StatusServiceUnavailable}, code: "vault_login_failed", retryable: true},
		"network error":      {loginErr: &vaultpki.Error{Op: vaultpki.OpLogin}, code: "vault_login_failed", retryable: true},
		"bad secret_id":      {loginErr: &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: http.StatusBadRequest}, code: "vault_login_rejected", retryable: false},
		"role refuses name":  {signErr: &vaultpki.Error{Op: vaultpki.OpSign, StatusCode: http.StatusBadRequest}, code: "vault_sign_rejected", retryable: false},
		"permission denied":  {signErr: &vaultpki.Error{Op: vaultpki.OpSign, StatusCode: http.StatusForbidden}, code: "vault_sign_rejected", retryable: false},
		"sign rate limited":  {signErr: &vaultpki.Error{Op: vaultpki.OpSign, StatusCode: http.StatusTooManyRequests}, code: "vault_sign_failed", retryable: true},
		"vault server error": {signErr: &vaultpki.Error{Op: vaultpki.OpSign, StatusCode: http.StatusInternalServerError}, code: "vault_sign_failed", retryable: true},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureVaultIssuance(t, &fixture, "app.example.com")
			fixture.vault.loginErr = tt.loginErr
			fixture.vault.signErr = tt.signErr
			_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
			if len(fixture.store.failJobCalls) != 1 {
				t.Fatalf("fail job calls = %#v", fixture.store.failJobCalls)
			}
			call := fixture.store.failJobCalls[0]
			if call.FailureCode != tt.code || call.Retryable != tt.retryable {
				t.Fatalf("failure = %s retryable=%v", call.FailureCode, call.Retryable)
			}
			if tt.signErr != nil && fixture.vault.revokedSelf != 1 {
				t.Fatal("the login token was not revoked after a sign failure")
			}
		})
	}
}

func TestVaultIssuanceWithoutCredentialsFailsWithoutRetry(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureVaultIssuance(t, &fixture, "app.example.com")
	store := fixture.service.Issuers.(fakeIssuerStore)
	store.vaultAuth = "{\"version\":\"1\",\"alg\":\"AES-256-GCM\",\"key_id\":\"default\",\"nonce\":\"AAAAAAAAAAAAAAAA\",\"ciphertext\":\"AAAA\",\"aad_context\":\"x\"}"
	fixture.service.Issuers = store
	_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if len(fixture.store.failJobCalls) != 1 || fixture.store.failJobCalls[0].FailureCode != "issuer_credentials_unavailable" || fixture.store.failJobCalls[0].Retryable {
		t.Fatalf("fail job calls = %#v", fixture.store.failJobCalls)
	}
	if len(fixture.vault.logins) != 0 {
		t.Fatal("Vault was called without usable credentials")
	}
}

func configureVaultRevocation(t *testing.T, fixture *issuanceWorkerFixture, versions int) {
	t.Helper()
	configureVaultIssuance(t, fixture, "app.example.com")
	fixture.store.claimJob.Reason = certificates.JobReasonRevocationRetry
	var list []certificates.CertificateVersion
	for i := 0; i < versions; i++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(0x0a0b + i)), Subject: pkix.Name{CommonName: "api.app.example.com"},
			DNSNames: []string{"api.app.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, fixture.vault.intermediate, &key.PublicKey, fixture.vault.key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		pending := certificates.IssuerRevocationPending
		list = append(list, certificates.CertificateVersion{
			ID: "7234567" + string(rune('0'+i)) + "-1234-4234-9234-123456789abc", CertificateID: fixture.job.CertificateID, Version: i + 1,
			Status: certificates.VersionStatusRevoked, CertPEM: &certPEM, IssuerRevocationStatus: &pending,
		})
	}
	fixture.store.listVersions = list
}

func TestVaultRevocationRevokesEachVersionBySerial(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureVaultRevocation(t, &fixture, 2)
	job, processed, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if err != nil || !processed || job.Status != certificates.JobStatusSucceeded {
		t.Fatalf("processed=%v err=%v status=%s failures=%#v", processed, err, job.Status, fixture.store.failJobCalls)
	}
	if strings.Join(fixture.vault.revoked, ",") != "0a:0b,0a:0c" {
		t.Fatalf("revoked serials = %v", fixture.vault.revoked)
	}
	if len(fixture.vault.logins) != 1 || fixture.vault.revokedSelf != 1 {
		t.Fatalf("logins=%d revoke-self=%d", len(fixture.vault.logins), fixture.vault.revokedSelf)
	}
	if len(fixture.store.revocationSucceeded) != 2 || len(fixture.store.revocationFailed) != 0 {
		t.Fatalf("succeeded=%d failed=%d", len(fixture.store.revocationSucceeded), len(fixture.store.revocationFailed))
	}
	if fixture.order.recorder != nil {
		for _, event := range fixture.order.recorder.events {
			if strings.HasPrefix(event, "revoke") {
				t.Fatal("vault revocation called the ACME client")
			}
		}
	}
}

func TestVaultRevocationFailuresAreOneLineAndClassified(t *testing.T) {
	for name, tt := range map[string]struct {
		err       error
		code      string
		retryable bool
	}{
		"sealed":    {err: &vaultpki.Error{Op: vaultpki.OpRevoke, StatusCode: http.StatusServiceUnavailable}, code: "vault_revocation_failed", retryable: true},
		"forbidden": {err: &vaultpki.Error{Op: vaultpki.OpRevoke, StatusCode: http.StatusForbidden}, code: "vault_revocation_rejected", retryable: false},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureVaultRevocation(t, &fixture, 2)
			fixture.vault.revokeErr = tt.err
			_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
			if len(fixture.store.revocationFailed) != 2 || fixture.store.revocationFailed[0].FailureCode != tt.code {
				t.Fatalf("revocation failed marks = %#v", fixture.store.revocationFailed)
			}
			if len(fixture.store.failJobCalls) != 1 {
				t.Fatalf("fail job calls = %#v", fixture.store.failJobCalls)
			}
			call := fixture.store.failJobCalls[0]
			if call.FailureCode != tt.code || call.Retryable != tt.retryable {
				t.Fatalf("failure = %s retryable=%v", call.FailureCode, call.Retryable)
			}
			if call.FailureMessage == nil || strings.ContainsAny(*call.FailureMessage, "\n\r") {
				t.Fatalf("failure message must be one line: %q", deref(call.FailureMessage))
			}
		})
	}
}

func parseTestPEMCertificates(t *testing.T, data string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
}
