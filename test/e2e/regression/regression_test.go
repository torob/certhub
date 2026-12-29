package regression

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/vaultpki"
	"github.com/torob/certhub/test/vaultpkitest"
)

const (
	issuerName     = "pebble_e2e"
	applicationKey = "e2e_app"

	// revocationStatusField is the certificate version field that reports
	// the revocation at the CA.
	revocationStatusField = "issuer_revocation_status"

	vaultIssuerName = "vault_e2e"
	vaultZone       = "certhub-e2e-vault.com"
)

// scenario keeps the state that later steps need.
type scenario struct {
	h *harness
	t *testing.T

	admin *apiClient
	app   *apiClient

	issuerID      string
	applicationID string
	appToken      string
	appTokenID    string
	pebbleRoots   *x509.CertPool

	certCF    string // Cloudflare zone, ecdsa-p256, apex and wildcard
	certArvan string // ArvanCloud zone, rsa-2048
	certCLI   string // Cloudflare zone, default key type, issued by certhub-cli
	certVault string // Vault issuer, ecdsa-p256

	vaultIssuerID string
	vaultPKI      vaultpkitest.Result
	vaultSecrets  []string
	// vaultRoleAlt is a second Vault role that the AppRole can sign with.
	// The scenario changes the vault issuer role to it and back.
	vaultRoleAlt string

	// requiredAuditActions overrides the audit actions that
	// auditAndSecrets requires.
	requiredAuditActions []string

	cliOutput string
}

var (
	domainsCF    = []string{cloudflareZone, "*." + cloudflareZone}
	domainsArvan = []string{"api." + arvanCloudZone}
	domainsCLI   = []string{"cli." + cloudflareZone}
	domainsVault = []string{"*." + vaultZone, "api." + vaultZone}
)

// TestE2ERegression runs the product end to end: the real certhub-server and
// certhub-cli binaries, Postgres, Pebble as the ACME CA, and mocked Cloudflare
// and ArvanCloud APIs. Pebble validates every DNS-01 challenge through
// challtestsrv, which holds the TXT records that the mocks receive.
func TestE2ERegression(t *testing.T) {
	requireE2E(t)
	h := newHarness(t)
	s := &scenario{h: h, t: t}
	t.Cleanup(s.saveResponseLog)

	steps := []struct {
		name string
		fn   func()
	}{
		{"admin login with password and TOTP", s.adminLogin},
		{"health: minimal /readyz, login-only /v1/readiness, /metrics only on the metrics listener", s.healthEndpoints},
		{"DNS providers and zones", s.dnsProviders},
		{"ACME issuer registers a Pebble account", s.acmeIssuer},
		{"application, domain scopes, and token", s.application},
		{"issuer allowlist refuses, then allows the ACME issuer", s.issuerAllowlist},
		{"issue certificates through Cloudflare and ArvanCloud DNS-01", s.issue},
		{"material downloads and certhub-cli sync", s.material},
		{"lifecycle: renew, overlap limit, revoke, rotate key, reissue", s.lifecycle},
		{"disabled issuer blocks issuance and serves existing material", s.disabledIssuer},
		{"domain scope refusal", s.domainScope},
		{"a failed DNS cleanup job is retried, then cleans the record", s.dnsCleanupRetry},
		{"allowlist removal stops reads and lifecycle", s.allowlistRemoval},
		{"vault issuer: create, allowlist, issue, verify, revoke, replace credentials, change role", s.vaultIssuer},
		{"audit events name the application token, and the token filter finds them", s.tokenAudit},
		{"web UI in a browser (CERTHUB_E2E_UI=1)", s.webUI},
		{"audit events, upstream use, and no secret leaks", s.auditAndSecrets},
	}
	for i, step := range steps {
		t.Logf("== step %d: %s", i+1, step.name)
		step.fn()
	}
}

func (s *scenario) adminLogin() {
	s.admin = s.h.loginAdmin()
	me := s.admin.must(http.MethodGet, "/v1/auth/me", nil, http.StatusOK)
	if !strings.Contains(string(me.Body), adminEmail) {
		s.t.Fatalf("/v1/auth/me does not show the admin: %s", me.Body)
	}
}

func (s *scenario) healthEndpoints() {
	anonymous := &apiClient{h: s.h}
	ready := anonymous.must(http.MethodGet, "/readyz", nil, http.StatusOK)
	if strings.TrimSpace(string(ready.Body)) != `{"ready":true}` {
		s.t.Fatalf("/readyz must show only the ready flag: %s", ready.Body)
	}
	anonymous.must(http.MethodGet, "/metrics", nil, http.StatusNotFound)
	anonymous.must(http.MethodGet, "/v1/readiness", nil, http.StatusUnauthorized)

	readiness := s.admin.must(http.MethodGet, "/v1/readiness", nil, http.StatusOK)
	checks := list(readiness.JSON, "checks")
	if readiness.JSON["ready"] != true || len(checks) == 0 {
		s.t.Fatalf("/v1/readiness: %s", readiness.Body)
	}
	for _, check := range checks {
		if str(check, "status") != "ok" {
			s.t.Fatalf("/v1/readiness check is not ok: %s", readiness.Body)
		}
	}

	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://" + s.h.metricsAddr + "/metrics")
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		s.t.Fatalf("metrics listener: status %d, content type %q: %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	for _, want := range []string{`certhub_http_requests_total{method="GET",path="/readyz",status="200",error_code=""}`, "certhub_platform_ready 1\n"} {
		if !strings.Contains(string(body), want) {
			s.t.Fatalf("metrics listener does not show %s:\n%s", want, body)
		}
	}
}

func (s *scenario) dnsProviders() {
	// Cloudflare in auto mode: zones come from the provider API.
	cf := s.admin.must(http.MethodPost, "/v1/dns-providers", map[string]any{
		"name": "cloudflare_e2e", "type": "cloudflare", "zone_mode": "auto", "status": "active",
		"credentials": map[string]any{"api_token": cloudflareToken},
	}, http.StatusCreated)
	cfID := str(obj(cf.JSON, "dns_provider"), "id")
	if strings.Contains(string(cf.Body), cloudflareToken) {
		s.t.Fatal("DNS provider response returned the Cloudflare token")
	}
	s.admin.must(http.MethodPost, "/v1/dns-providers/"+cfID+"/zones/refresh", map[string]any{}, http.StatusAccepted)
	waitFor(s.t, 60*time.Second, "Cloudflare zone refresh", func() error {
		zones := s.admin.must(http.MethodGet, "/v1/dns-providers/"+cfID+"/zones", nil, http.StatusOK)
		for _, zone := range list(zones.JSON, "zones") {
			if str(zone, "zone_name") == cloudflareZone {
				return nil
			}
		}
		return fmt.Errorf("zone %s is not listed: %s", cloudflareZone, zones.Body)
	})

	// ArvanCloud in manual mode: discover, then add the zone.
	arvan := s.admin.must(http.MethodPost, "/v1/dns-providers", map[string]any{
		"name": "arvancloud_e2e", "type": "arvancloud", "zone_mode": "manual", "status": "active",
		"credentials": map[string]any{"api_key": arvanCloudKey},
	}, http.StatusCreated)
	arvanID := str(obj(arvan.JSON, "dns_provider"), "id")
	discovered := s.admin.must(http.MethodGet, "/v1/dns-providers/"+arvanID+"/zones/discovered", nil, http.StatusOK)
	if !strings.Contains(string(discovered.Body), arvanCloudZone) {
		s.t.Fatalf("ArvanCloud discovery does not list %s: %s", arvanCloudZone, discovered.Body)
	}
	s.admin.must(http.MethodPost, "/v1/dns-providers/"+arvanID+"/zones", map[string]any{"zone_name": arvanCloudZone}, http.StatusCreated)

	// Certhub sent the stored credentials on every provider request.
	for name, stats := range map[string]*dnsMockStats{"Cloudflare": &s.h.cloudflare.stats, "ArvanCloud": &s.h.arvan.stats} {
		requests, authFailures := stats.counts()
		if requests == 0 || authFailures != 0 {
			s.t.Fatalf("%s mock: %d requests, %d unauthorized", name, requests, authFailures)
		}
	}
}

func (s *scenario) acmeIssuer() {
	resp := s.admin.must(http.MethodPost, "/v1/issuers", map[string]any{
		"name": issuerName, "type": "acme",
		"directory_url":          "https://" + acmeHost + "/dir",
		"default":                true,
		"status":                 "active",
		"renewal_window_seconds": 2592000,
		"contact_email":          "pki@certhub-e2e.test",
	}, http.StatusCreated)
	issuer := obj(resp.JSON, "issuer")
	s.issuerID = str(issuer, "id")
	if str(issuer, "status") != "active" || issuer["default"] != true {
		s.t.Fatalf("issuer must be active and default: %s", resp.Body)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(s.h.pebbleGet("/roots/0")) {
		s.t.Fatal("Pebble root is not PEM")
	}
	s.pebbleRoots = roots
}

func (s *scenario) application() {
	resp := s.admin.must(http.MethodPost, "/v1/applications", map[string]any{
		"name": applicationKey, "display_name": "E2E Application", "status": "active",
		"trusted_source_cidrs": []string{"127.0.0.1/32"},
	}, http.StatusCreated)
	s.applicationID = str(obj(resp.JSON, "application"), "id")
	for _, scope := range []string{cloudflareZone, "*." + cloudflareZone, "*." + arvanCloudZone, "*." + vaultZone} {
		s.admin.must(http.MethodPost, "/v1/applications/"+s.applicationID+"/domain-scopes", map[string]any{"value": scope}, http.StatusCreated)
	}
	token := s.admin.must(http.MethodPost, "/v1/applications/"+s.applicationID+"/tokens", map[string]any{"name": "e2e-sync"}, http.StatusCreated)
	s.appToken = str(token.JSON, "token_value")
	s.appTokenID = str(obj(token.JSON, "token"), "id")
	if !strings.HasPrefix(s.appToken, "cth_app_v1_") {
		s.t.Fatalf("token create returned no application token: %s", token.Body)
	}
	s.app = &apiClient{h: s.h, token: s.appToken}
}

// issuerAllowlist checks that a new application cannot use any issuer, also
// the default one, until an admin adds the issuer to its allowlist.
func (s *scenario) issuerAllowlist() {
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": domainsCF, "key_type": "ecdsa-p256"}, http.StatusForbidden, "issuer_not_authorized")
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": domainsCF, "key_type": "ecdsa-p256", "issuer": issuerName}, http.StatusForbidden, "issuer_not_authorized")
	s.admin.must(http.MethodPost, "/v1/applications/"+s.applicationID+"/issuers", map[string]any{"issuer_id": s.issuerID}, http.StatusCreated)
	s.admin.expectError(http.MethodPost, "/v1/applications/"+s.applicationID+"/issuers", map[string]any{"issuer_id": s.issuerID}, http.StatusConflict, "conflict")
	allowlist := s.admin.must(http.MethodGet, "/v1/applications/"+s.applicationID+"/issuers", nil, http.StatusOK)
	entries := list(allowlist.JSON, "issuers")
	if len(entries) != 1 || str(entries[0], "issuer_name") != issuerName {
		s.t.Fatalf("allowlist = %s", allowlist.Body)
	}
}

func (s *scenario) issue() {
	s.certCF = s.ensure(domainsCF, "ecdsa-p256", "")
	s.certArvan = s.ensure(domainsArvan, "rsa-2048", "")
	cf := s.waitMaterial(domainsCF, "ecdsa-p256", "")
	arvan := s.waitMaterial(domainsArvan, "rsa-2048", "")
	leafCF := verifyChain(s.t, str(cf.JSON, "cert_pem"), str(cf.JSON, "chain_pem"), s.pebbleRoots, "www."+cloudflareZone)
	verifyChain(s.t, str(cf.JSON, "cert_pem"), str(cf.JSON, "chain_pem"), s.pebbleRoots, cloudflareZone)
	leafArvan := verifyChain(s.t, str(arvan.JSON, "cert_pem"), str(arvan.JSON, "chain_pem"), s.pebbleRoots, domainsArvan[0])
	if leafCF.PublicKeyAlgorithm != x509.ECDSA || leafArvan.PublicKeyAlgorithm != x509.RSA {
		s.t.Fatalf("key types differ from the request: %v, %v", leafCF.PublicKeyAlgorithm, leafArvan.PublicKeyAlgorithm)
	}
	if str(cf.JSON, "fullchain_pem") != str(cf.JSON, "cert_pem")+str(cf.JSON, "chain_pem") {
		s.t.Fatal("fullchain_pem must be cert_pem followed by chain_pem")
	}
	s.waitTXTCleanup()
}

func (s *scenario) material() {
	// User download by certificate ID.
	archive := s.admin.must(http.MethodGet, "/v1/certificates/"+s.certCF+"/tls-archive", nil, http.StatusOK)
	requireArchiveFiles(s.t, archive.Body, "cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "metadata.json")
	// Application download by criteria.
	appArchive := s.app.must(http.MethodPost, "/v1/sync/certificates/tls-archive", map[string]any{"domains": domainsArvan, "key_type": "rsa-2048"}, http.StatusOK)
	requireArchiveFiles(s.t, appArchive.Body, "cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "metadata.json")

	// certhub-cli issues a new certificate and writes the files.
	outDir := filepath.Join(s.h.dir, "cli-out")
	configPath := filepath.Join(s.h.dir, "cli.yaml")
	writeFile(s.t, configPath, []byte(fmt.Sprintf(`url: %q
sync:
  wait: true
  per_certificate_timeout: 4m
  poll_interval: 2s
certificates:
  - domains: [%q]
    out_dir: %q
`, s.h.serverURL, domainsCLI[0], outDir)), 0o600)
	cmd := exec.Command(s.h.binary("certhub-cli"), "run", "--once", "--config", configPath)
	cmd.Env = s.h.processEnv("CERTHUB_TOKEN=" + s.appToken)
	out, err := cmd.CombinedOutput()
	s.cliOutput = string(out)
	_ = os.WriteFile(filepath.Join(s.h.artifacts, "certhub-cli.log"), out, 0o600)
	if err != nil {
		s.t.Fatalf("certhub-cli run --once failed: %v\n%s", err, out)
	}
	// certhub-cli writes each release in its own directory and points
	// out_dir/current at the newest one.
	current := filepath.Join(outDir, "current")
	for _, name := range []string{"cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"} {
		if _, err := os.Stat(filepath.Join(current, name)); err != nil {
			s.t.Fatalf("certhub-cli did not write %s: %v\n%s", name, err, out)
		}
	}
	certPEM, _ := os.ReadFile(filepath.Join(current, "cert.pem"))
	chainPEM, _ := os.ReadFile(filepath.Join(current, "chain.pem"))
	leaf := verifyChain(s.t, string(certPEM), string(chainPEM), s.pebbleRoots, domainsCLI[0])
	if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P384() {
		s.t.Fatalf("the default key type of certhub-cli gave a %T, want ECDSA P-384", leaf.PublicKey)
	}
	if strings.Contains(s.cliOutput, s.appToken) {
		s.t.Fatal("certhub-cli output shows the application token")
	}
	s.certCLI = s.certificateIDFor(domainsCLI)
	// The server and the CLI have the same default, so a request without a key
	// type gets the certificate of the CLI.
	same := obj(s.app.must(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": domainsCLI}, http.StatusOK).JSON, "certificate")
	if str(same, "id") != s.certCLI || str(same, "key_type") != "ecdsa-p384" {
		s.t.Fatalf("a request without a key type selected %v, want certificate %s with ecdsa-p384", same, s.certCLI)
	}
	s.waitTXTCleanup()
}

func (s *scenario) lifecycle() {
	// Renewal is refused before the renewal window.
	s.admin.expectError(http.MethodPost, "/v1/certificates/"+s.certCF+"/renew", map[string]any{}, http.StatusConflict, "renewal_not_due")
	// Pebble leaves are valid for 90 days. A 100-day window makes them due.
	s.admin.must(http.MethodPatch, "/v1/issuers/"+s.issuerID, map[string]any{"renewal_window_seconds": 100 * 86400}, http.StatusOK)
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certCF+"/renew", map[string]any{}, http.StatusAccepted)
	v2 := s.waitVersion(s.certCF, 2, "valid")
	// Two active valid versions: the overlap limit refuses a key rotation.
	s.admin.expectError(http.MethodPost, "/v1/certificates/"+s.certCF+"/rotate-key", map[string]any{}, http.StatusConflict, "renewal_overlap_exists")

	// Revoke version 1. Pebble must show it as revoked.
	v1 := s.version(s.certCF, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certCF+"/versions/"+str(v1, "id")+"/revoke", map[string]any{"reason": "superseded"}, http.StatusAccepted)
	s.waitRevocation(s.certCF, 1)

	// One active valid version is left, so the key rotation works now.
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certCF+"/rotate-key", map[string]any{}, http.StatusAccepted)
	v3 := s.waitVersion(s.certCF, 3, "valid")
	if str(v3, "key_fingerprint_sha256") == str(v2, "key_fingerprint_sha256") {
		s.t.Fatal("key rotation kept the same key")
	}

	// Revoke the only version of the ArvanCloud certificate, then reissue it.
	arvanV1 := s.version(s.certArvan, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certArvan+"/versions/"+str(arvanV1, "id")+"/revoke", map[string]any{"reason": "cessation_of_operation"}, http.StatusAccepted)
	s.waitRevocation(s.certArvan, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certArvan+"/reissue", map[string]any{}, http.StatusAccepted)
	s.waitVersion(s.certArvan, 2, "valid")
	material := s.waitMaterial(domainsArvan, "rsa-2048", "")
	verifyChain(s.t, str(material.JSON, "cert_pem"), str(material.JSON, "chain_pem"), s.pebbleRoots, domainsArvan[0])

	s.admin.must(http.MethodPatch, "/v1/issuers/"+s.issuerID, map[string]any{"renewal_window_seconds": 2592000}, http.StatusOK)
	s.waitTXTCleanup()
}

func (s *scenario) disabledIssuer() {
	s.admin.must(http.MethodPatch, "/v1/issuers/"+s.issuerID, map[string]any{"status": "disabled"}, http.StatusOK)
	// No new issuance with a disabled issuer.
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": []string{"new." + cloudflareZone}, "key_type": "ecdsa-p256", "issuer": issuerName}, http.StatusBadRequest, "invalid_request")
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": []string{"new." + cloudflareZone}, "key_type": "ecdsa-p256"}, http.StatusConflict, "issuer_not_configured")
	s.admin.expectError(http.MethodPost, "/v1/certificates/"+s.certCF+"/rotate-key", map[string]any{}, http.StatusConflict, "issuer_not_configured")
	// Existing material is still served for the named issuer.
	s.app.must(http.MethodPost, "/v1/sync/certificates/tls-material", map[string]any{"domains": domainsCF, "key_type": "ecdsa-p256", "issuer": issuerName}, http.StatusOK)
	s.admin.must(http.MethodPatch, "/v1/issuers/"+s.issuerID, map[string]any{"status": "active"}, http.StatusOK)
}

func (s *scenario) domainScope() {
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": []string{"outside-scope.example.com"}, "key_type": "ecdsa-p256"}, http.StatusForbidden, "domain_not_authorized")
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": []string{"a.b." + cloudflareZone}, "key_type": "ecdsa-p256"}, http.StatusForbidden, "domain_not_authorized")
}

// dnsCleanupRetry checks the fix for failure messages with several lines: a
// DNS cleanup failure used to make a two-line message that the database
// refused, so the cleanup job stayed running until its lease ended. Now the
// job fails with a one-line message, waits for its retry, and then cleans the
// TXT record.
func (s *scenario) dnsCleanupRetry() {
	domains := []string{"cleanup-retry." + cloudflareZone}
	s.h.cloudflare.setFailDeletesFor("cleanup-retry")
	certID := s.ensure(domains, "ecdsa-p256", "")
	s.waitMaterial(domains, "ecdsa-p256", "")
	// The API lists worker events only for certificate versions, and a DNS
	// cleanup job has no version, so the test reads the rows directly. On a
	// retry the repository clears the job failure and raises the attempt.
	// Before the fix, the job stayed running with attempt 1.
	var status string
	var attempt int
	waitFor(s.t, 90*time.Second, "retried DNS cleanup job", func() error {
		if err := s.h.queryRow(`
select status, attempt
from certificate_issuance_jobs
where certificate_id = $1 and reason = 'dns_cleanup'
order by created_at desc
limit 1`, []any{certID}, &status, &attempt); err != nil {
			return err
		}
		if attempt < 2 {
			return fmt.Errorf("cleanup job status %s attempt %d", status, attempt)
		}
		return nil
	})
	var jobStatusAfterFailure, failureMessage string
	if err := s.h.queryRow(`
select coalesce(metadata->>'job_status_after_failure', ''), coalesce(metadata->>'failure_message', '')
from certificate_events
where certificate_id = $1
  and event_type = 'certificate_issuance_failed'
  and metadata->>'failure_code' = 'dns_challenge_cleanup_failed'
order by created_at asc
limit 1`, []any{certID}, &jobStatusAfterFailure, &failureMessage); err != nil {
		s.t.Fatalf("failed cleanup event: %v", err)
	}
	if jobStatusAfterFailure != "pending" || failureMessage == "" || strings.ContainsAny(failureMessage, "\n\r") {
		s.t.Fatalf("failed cleanup event: job_status_after_failure=%q failure_message=%q", jobStatusAfterFailure, failureMessage)
	}
	s.h.cloudflare.setFailDeletesFor("")
	s.waitTXTCleanup()
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// allowlistRemoval removes the ACME issuer from the allowlist: reads and
// lifecycle actions stop with issuer_not_authorized. Then it adds it back.
func (s *scenario) allowlistRemoval() {
	s.admin.must(http.MethodDelete, "/v1/applications/"+s.applicationID+"/issuers/"+s.issuerID, nil, http.StatusNoContent)
	s.app.expectError(http.MethodPost, "/v1/sync/certificates/tls-material", map[string]any{"domains": domainsCF, "key_type": "ecdsa-p256"}, http.StatusForbidden, "issuer_not_authorized")
	s.admin.expectError(http.MethodPost, "/v1/certificates/"+s.certCF+"/rotate-key", map[string]any{}, http.StatusForbidden, "issuer_not_authorized")
	s.admin.must(http.MethodPost, "/v1/applications/"+s.applicationID+"/issuers", map[string]any{"issuer_id": s.issuerID}, http.StatusCreated)
	s.app.must(http.MethodPost, "/v1/sync/certificates/tls-material", map[string]any{"domains": domainsCF, "key_type": "ecdsa-p256"}, http.StatusOK)
}

// vaultIssuer runs the private PKI path of the design: a Vault PKI with a
// root, a name-constrained intermediate, a leaf role, and an AppRole. Certhub
// issues through the Vault front server, which allows only the Certhub paths.
func (s *scenario) vaultIssuer() {
	admin := vaultpkitest.Admin{HTTP: &http.Client{Timeout: 30 * time.Second}, Address: "http://" + vaultAddr, Token: vaultRootToken}
	ctx := context.Background()
	layout := vaultpkitest.DefaultLayout(vaultZone, domainsVault)
	pki, err := admin.Setup(ctx, layout)
	if err != nil {
		s.t.Fatalf("vault setup: %v", err)
	}
	s.vaultPKI = pki
	s.vaultSecrets = append(s.vaultSecrets, pki.RoleID, pki.SecretID)
	create := func(secretID string) apiResponse {
		return s.admin.do(http.MethodPost, "/v1/issuers", map[string]any{
			"name": vaultIssuerName, "type": "vault", "status": "active", "renewal_window_seconds": 1296000,
			"vault": map[string]any{
				"address": "https://" + vaultHost, "mount": layout.IntermediateMount, "role": layout.Role,
				"auth": map[string]any{"role_id": pki.RoleID, "secret_id": secretID},
			},
		})
	}
	// A wrong secret_id fails the login test, and nothing is stored.
	if resp := create("wrong-secret-id"); resp.Status != http.StatusBadRequest || !strings.Contains(string(resp.Body), "Vault refused the AppRole login") {
		s.t.Fatalf("wrong secret_id: status %d: %s", resp.Status, resp.Body)
	}
	resp := create(pki.SecretID)
	if resp.Status != http.StatusCreated {
		s.t.Fatalf("create vault issuer: status %d: %s", resp.Status, resp.Body)
	}
	issuer := obj(resp.JSON, "issuer")
	s.vaultIssuerID = str(issuer, "id")
	if strings.Contains(string(resp.Body), pki.SecretID) || strings.Contains(string(resp.Body), pki.RoleID) || issuer["default"] != false {
		s.t.Fatalf("vault issuer response: %s", resp.Body)
	}

	// The application needs the vault issuer on its allowlist.
	vaultCriteria := map[string]any{"domains": domainsVault, "key_type": "ecdsa-p256", "issuer": vaultIssuerName}
	s.app.expectError(http.MethodPost, "/v1/sync/certificates", vaultCriteria, http.StatusForbidden, "issuer_not_authorized")
	s.admin.must(http.MethodPost, "/v1/applications/"+s.applicationID+"/issuers", map[string]any{"issuer_id": s.vaultIssuerID}, http.StatusCreated)
	// Certhub does not limit the key types of a vault issuer; the Vault role
	// decides. This role signs only ECDSA keys, so an RSA request is accepted
	// and its issuance fails with the Vault message.
	rsaCert := s.ensure(domainsVault, "rsa-2048", vaultIssuerName)
	var rsaFailure map[string]any
	waitFor(s.t, 2*time.Minute, "rsa certificate of the vault issuer fails", func() error {
		rsaFailure = obj(s.admin.must(http.MethodGet, "/v1/certificates/"+rsaCert, nil, http.StatusOK).JSON, "certificate")
		if got := str(rsaFailure, "status"); got != "failed" {
			return fmt.Errorf("status %s", got)
		}
		return nil
	})
	s.t.Logf("rsa failure: %v: %v", rsaFailure["failure_code"], rsaFailure["failure_message"])
	if str(rsaFailure, "failure_code") != "vault_sign_rejected" || !strings.Contains(str(rsaFailure, "failure_message"), "role requires keys of type ec") {
		s.t.Fatalf("rsa failure is not clear: %v", rsaFailure)
	}
	// Remove it, so that the later steps and the browser test do not see it.
	// The delete waits until the failed job is no longer active.
	waitFor(s.t, 30*time.Second, "delete the failed rsa certificate", func() error {
		if resp := s.admin.do(http.MethodDelete, "/v1/certificates/"+rsaCert, map[string]any{}); resp.Status != http.StatusNoContent {
			return fmt.Errorf("status %d: %s", resp.Status, resp.Body)
		}
		return nil
	})
	s.certVault = s.ensure(domainsVault, "ecdsa-p256", vaultIssuerName)
	material := s.waitMaterial(domainsVault, "ecdsa-p256", vaultIssuerName)
	vaultRoots := x509.NewCertPool()
	if !vaultRoots.AppendCertsFromPEM([]byte(pki.RootPEM)) {
		s.t.Fatal("vault root is not PEM")
	}
	leaf := verifyChain(s.t, str(material.JSON, "cert_pem"), str(material.JSON, "chain_pem"), vaultRoots, "www."+vaultZone)
	verifyChain(s.t, str(material.JSON, "cert_pem"), str(material.JSON, "chain_pem"), vaultRoots, "api."+vaultZone)
	chain := parsePEMCertificates(s.t, []byte(str(material.JSON, "chain_pem")))
	if len(chain) != 1 || chain[0].CheckSignatureFrom(chain[0]) == nil {
		s.t.Fatalf("chain_pem must be only the intermediate, without the root (%d certificates)", len(chain))
	}
	if str(material.JSON, "fullchain_pem") != str(material.JSON, "cert_pem")+str(material.JSON, "chain_pem") {
		s.t.Fatal("fullchain_pem must be the leaf followed by the intermediate")
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		s.t.Fatalf("leaf usage = %v %v", leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime > 31*24*time.Hour {
		s.t.Fatalf("leaf lifetime = %s, want the 720h role ttl", lifetime)
	}

	// Revocation reaches Vault.
	v1 := s.version(s.certVault, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certVault+"/versions/"+str(v1, "id")+"/revoke", map[string]any{"reason": "superseded"}, http.StatusAccepted)
	waitFor(s.t, 2*time.Minute, "vault revocation", func() error {
		v := s.version(s.certVault, 1)
		if got := str(v, revocationStatusField); got != "succeeded" {
			return fmt.Errorf("%s=%s failure=%v", revocationStatusField, got, v["issuer_revocation_failure_code"])
		}
		return nil
	})
	revokedAt, err := admin.RevocationTime(ctx, layout.IntermediateMount, vaultpki.FormatSerial(leaf.SerialNumber))
	if err != nil || revokedAt == 0 {
		s.t.Fatalf("Vault does not show the leaf as revoked: %d, %v", revokedAt, err)
	}

	// Replace the AppRole credentials with a new secret_id, then reissue
	// with them.
	newSecretID := s.newVaultSecretID(layout.AppRole)
	s.admin.expectError(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"auth": map[string]any{"secret_id": newSecretID}}}, http.StatusBadRequest, "invalid_request")
	s.admin.expectError(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"mount": "other-mount"}}, http.StatusBadRequest, "invalid_request")
	patched := s.admin.must(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"auth": map[string]any{"role_id": pki.RoleID, "secret_id": newSecretID}}}, http.StatusOK)
	if strings.Contains(string(patched.Body), newSecretID) {
		s.t.Fatal("patch response shows the new secret_id")
	}
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certVault+"/reissue", map[string]any{}, http.StatusAccepted)
	s.waitVersion(s.certVault, 2, "valid")

	// Change the Vault role. Certhub does not call Vault for the change; the
	// next sign call uses the new role. The mount stays immutable.
	s.vaultRoleAlt = layout.Role + "-v2"
	if err := admin.AddRole(ctx, layout, s.vaultRoleAlt); err != nil {
		s.t.Fatalf("add vault role: %v", err)
	}
	s.admin.expectError(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"role": "leaf/other"}}, http.StatusBadRequest, "invalid_request")
	patched = s.admin.must(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"role": s.vaultRoleAlt}}, http.StatusOK)
	if got := obj(obj(patched.JSON, "issuer"), "vault"); str(got, "role") != s.vaultRoleAlt || str(got, "mount") != layout.IntermediateMount {
		s.t.Fatalf("role change response: %s", patched.Body)
	}
	if changes := s.vaultRoleChanges(); len(changes) != 1 || changes[0] != [2]string{layout.Role, s.vaultRoleAlt} {
		s.t.Fatalf("issuer_updated vault_role changes = %v", changes)
	}
	// Version 2 is valid, so reissue is refused; a key rotation signs again.
	s.admin.must(http.MethodPost, "/v1/certificates/"+s.certVault+"/rotate-key", map[string]any{}, http.StatusAccepted)
	s.waitVersion(s.certVault, 3, "valid")
	if seen, _ := s.h.vaultFront.snapshot(); seen["/v1/torob-intermediates/sign/"+s.vaultRoleAlt] == 0 {
		s.t.Fatalf("Certhub did not sign with the new role (seen %v)", seen)
	}
	// Change the role back. The browser test expects the first role.
	s.admin.must(http.MethodPatch, "/v1/issuers/"+s.vaultIssuerID, map[string]any{"vault": map[string]any{"role": layout.Role}}, http.StatusOK)
	if changes := s.vaultRoleChanges(); len(changes) != 2 || changes[1] != [2]string{s.vaultRoleAlt, layout.Role} {
		s.t.Fatalf("issuer_updated vault_role changes = %v", changes)
	}

	// Certhub used only the allowed Vault paths, through the front server.
	seen, denied := s.h.vaultFront.snapshot()
	if len(denied) != 0 {
		s.t.Fatalf("Certhub called Vault paths outside the allowlist: %v", denied)
	}
	for _, path := range []string{"/v1/auth/approle/login", "/v1/torob-intermediates/sign/" + layout.Role, "/v1/torob-intermediates/revoke", "/v1/auth/token/revoke-self"} {
		if seen[path] == 0 {
			s.t.Fatalf("Certhub never called %s (seen %v)", path, seen)
		}
	}
}

// vaultRoleChanges returns the vault_role changes (old, new) in the
// issuer_updated audit events of the vault issuer, oldest first.
func (s *scenario) vaultRoleChanges() [][2]string {
	resp := s.admin.must(http.MethodGet, "/v1/audit-events?action=issuer_updated&target_type=issuer&target_id="+s.vaultIssuerID+"&limit=100", nil, http.StatusOK)
	var out [][2]string
	events := list(resp.JSON, "audit_events")
	// The list is newest first.
	for i := len(events) - 1; i >= 0; i-- {
		change := obj(obj(obj(events[i], "metadata"), "changes"), "vault_role")
		if change == nil {
			continue
		}
		out = append(out, [2]string{str(change, "old"), str(change, "new")})
	}
	return out
}

// newVaultSecretID makes a new secret_id for the AppRole with the Vault root
// token, as an admin does on the Vault VM.
func (s *scenario) newVaultSecretID(appRole string) string {
	var body struct {
		Data struct {
			SecretID string `json:"secret_id"`
		} `json:"data"`
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+vaultAddr+"/v1/auth/approle/role/"+appRole+"/secret-id", strings.NewReader("{}"))
	req.Header.Set("X-Vault-Token", vaultRootToken)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Data.SecretID == "" {
		s.t.Fatalf("new secret_id: %v", err)
	}
	s.vaultSecrets = append(s.vaultSecrets, body.Data.SecretID)
	return body.Data.SecretID
}

// webUI runs the browser test (test/e2e/ui/ui_regression.mjs) against this
// server and its data. Then it checks through the API that the changes made
// in the browser reached the server.
func (s *scenario) webUI() {
	if os.Getenv("CERTHUB_E2E_UI") != "1" {
		s.t.Log("skipped: set CERTHUB_E2E_UI=1 to run the browser test")
		return
	}
	layout := vaultpkitest.DefaultLayout(vaultZone, domainsVault)
	replaceSecret := s.newVaultSecretID(layout.AppRole)
	createSecret := s.newVaultSecretID(layout.AppRole)
	script := filepath.Join(s.h.repoRoot, "test", "e2e", "ui", "ui_regression.mjs")
	cmd := exec.Command("node", script)
	cmd.Dir = filepath.Join(s.h.repoRoot, "test", "e2e", "ui")
	cmd.Env = append(os.Environ(),
		"CERTHUB_UI_URL="+s.h.serverURL,
		"CERTHUB_UI_ARTIFACTS="+filepath.Join(s.h.artifacts, "ui"),
		"CERTHUB_UI_PLAYWRIGHT_DIR="+os.Getenv("CERTHUB_E2E_PLAYWRIGHT_DIR"),
		"CERTHUB_UI_EMAIL="+adminEmail,
		"CERTHUB_UI_PASSWORD="+adminPassword,
		"CERTHUB_UI_TOTP_SECRET="+s.h.adminTOTPSecret,
		"CERTHUB_UI_ACME_ISSUER_NAME="+issuerName,
		"CERTHUB_UI_APPLICATION_ID="+s.applicationID,
		"CERTHUB_UI_VAULT_ISSUER_ID="+s.vaultIssuerID,
		"CERTHUB_UI_VAULT_ISSUER_NAME="+vaultIssuerName,
		"CERTHUB_UI_VAULT_ADDRESS=https://"+vaultHost,
		"CERTHUB_UI_VAULT_MOUNT="+layout.IntermediateMount,
		"CERTHUB_UI_VAULT_ROLE="+layout.Role,
		"CERTHUB_UI_VAULT_ROLE_ALT="+s.vaultRoleAlt,
		"CERTHUB_UI_VAULT_ROLE_ID="+s.vaultPKI.RoleID,
		"CERTHUB_UI_VAULT_SECRET_ID_REPLACE="+replaceSecret,
		"CERTHUB_UI_VAULT_SECRET_ID_CREATE="+createSecret,
		"CERTHUB_UI_VAULT_CERTIFICATE_ID="+s.certVault,
	)
	out, err := cmd.CombinedOutput()
	_ = os.WriteFile(filepath.Join(s.h.artifacts, "ui-regression.log"), out, 0o600)
	s.t.Logf("browser test output:\n%s", out)
	if err != nil {
		s.t.Fatalf("browser test failed: %v (screenshots in %s)", err, filepath.Join(s.h.artifacts, "ui"))
	}
	// The browser changes reached the server.
	replaced := s.admin.must(http.MethodGet, "/v1/audit-events?action=issuer_credentials_replaced", nil, http.StatusOK)
	if n := len(list(replaced.JSON, "audit_events")); n != 2 {
		s.t.Fatalf("issuer_credentials_replaced events = %d, want 2 (API and browser)", n)
	}
	// The browser changed the role to the second role and back.
	roleChanges := s.vaultRoleChanges()
	wantRoleChanges := [][2]string{{layout.Role, s.vaultRoleAlt}, {s.vaultRoleAlt, layout.Role}, {layout.Role, s.vaultRoleAlt}, {s.vaultRoleAlt, layout.Role}}
	if fmt.Sprint(roleChanges) != fmt.Sprint(wantRoleChanges) {
		s.t.Fatalf("vault_role changes = %v, want %v (API and browser)", roleChanges, wantRoleChanges)
	}
	issuers := s.admin.must(http.MethodGet, "/v1/issuers?limit=100", nil, http.StatusOK)
	if !strings.Contains(string(issuers.Body), `"vault_ui_e2e"`) {
		s.t.Fatal("the vault issuer created in the browser is missing")
	}
	apps := s.admin.must(http.MethodGet, "/v1/applications?limit=100", nil, http.StatusOK)
	var uiAppID string
	for _, app := range list(apps.JSON, "applications") {
		if str(app, "name") == "ui_app_e2e" {
			uiAppID = str(app, "id")
		}
	}
	if uiAppID == "" {
		s.t.Fatal("the application created in the browser is missing")
	}
	allowed := s.admin.must(http.MethodGet, "/v1/applications/"+uiAppID+"/issuers", nil, http.StatusOK)
	entries := list(allowed.JSON, "issuers")
	if len(entries) != 1 || str(entries[0], "issuer_name") != issuerName {
		s.t.Fatalf("browser-created application allowlist = %s", allowed.Body)
	}
}

// tokenAudit checks that each private key read of the application names the
// token that the client used, and that the application_token_id filter
// returns only the events of that token.
func (s *scenario) tokenAudit() {
	if s.appTokenID == "" {
		s.t.Fatal("the token create response has no token id")
	}
	base := "/v1/audit-events?application_id=" + s.applicationID + "&action=private_key_read&limit=100"
	all := list(s.admin.must(http.MethodGet, base, nil, http.StatusOK).JSON, "audit_events")
	appReads := 0
	for _, event := range all {
		switch str(event, "identity_type") {
		case "application":
			appReads++
			if str(event, "application_token_id") != s.appTokenID || str(event, "application_token_name") != "e2e-sync" {
				s.t.Fatalf("application private_key_read event does not name the e2e-sync token: %v", event)
			}
		default:
			if event["application_token_id"] != nil || event["application_token_name"] != nil {
				s.t.Fatalf("%s private_key_read event has a token: %v", str(event, "identity_type"), event)
			}
		}
	}
	if appReads == 0 {
		s.t.Fatal("no private_key_read event of the application")
	}
	filtered := list(s.admin.must(http.MethodGet, base+"&application_token_id="+s.appTokenID, nil, http.StatusOK).JSON, "audit_events")
	if len(filtered) != appReads {
		s.t.Fatalf("token filter returned %d events, want %d", len(filtered), appReads)
	}
	other := list(s.admin.must(http.MethodGet, base+"&application_token_id=00000000-0000-4000-8000-000000000000", nil, http.StatusOK).JSON, "audit_events")
	if len(other) != 0 {
		s.t.Fatalf("an unknown token matched %d events", len(other))
	}
	s.admin.expectError(http.MethodGet, "/v1/audit-events?application_token_id=not-a-uuid", nil, http.StatusBadRequest, "invalid_request")
}

func (s *scenario) auditAndSecrets() {
	actions := s.requiredAuditActions
	if len(actions) == 0 {
		actions = []string{"dns_provider_created", "issuer_created", "application_created", "domain_scope_created", "certificate_created", "certificate_revoked", "application_issuer_added", "application_issuer_removed", "issuer_credentials_replaced"}
	}
	for _, action := range actions {
		resp := s.admin.must(http.MethodGet, "/v1/audit-events?action="+action, nil, http.StatusOK)
		if len(list(resp.JSON, "audit_events")) == 0 {
			s.t.Fatalf("no %s audit event", action)
		}
	}
	// All upstream traffic went through the mocks, and nothing else left the host.
	if denied := s.h.proxy.deniedRequests(); len(denied) != 0 {
		s.t.Fatalf("Certhub tried to reach hosts that are not mocked: %v", denied)
	}
	for _, host := range []string{acmeHost, cloudflareHost, arvanCloudHost, vaultHost} {
		if s.h.proxy.useCount(host+":443") == 0 {
			s.t.Fatalf("Certhub never reached %s through the proxy", host)
		}
	}
	_, _, _, syncErrors := s.h.txt.snapshot()
	if len(syncErrors) != 0 {
		s.t.Fatalf("challtestsrv sync errors: %v", syncErrors)
	}
	// No secret in the server log, the CLI output, or the API responses.
	serverLog := s.h.serverLog.String()
	if strings.Contains(serverLog, "panic:") {
		s.t.Fatal("server log contains a panic")
	}
	responseMu.Lock()
	responses := responseLog.String()
	responseMu.Unlock()
	canaries := []string{cloudflareToken, arvanCloudKey, adminPassword, s.h.adminTOTPSecret, vaultRootToken, "SECRETCANARY"}
	canaries = append(canaries, s.vaultSecrets...)
	for _, canary := range canaries {
		for name, text := range map[string]string{"server log": serverLog, "certhub-cli output": s.cliOutput, "API responses": responses} {
			if strings.Contains(text, canary) {
				s.t.Fatalf("%s leaks a secret (%.12s...)", name, canary)
			}
		}
	}
	for name, text := range map[string]string{"server log": serverLog, "certhub-cli output": s.cliOutput} {
		if strings.Contains(text, s.appToken) || strings.Contains(text, "PRIVATE KEY") {
			s.t.Fatalf("%s leaks an application token or a private key", name)
		}
	}
}

// ensure requests a certificate with the application token and returns its ID.
func (s *scenario) ensure(domains []string, keyType, issuer string) string {
	body := map[string]any{"domains": domains, "key_type": keyType}
	if issuer != "" {
		body["issuer"] = issuer
	}
	resp := s.app.do(http.MethodPost, "/v1/sync/certificates", body)
	if resp.Status != http.StatusAccepted && resp.Status != http.StatusOK {
		s.t.Fatalf("ensure %v: status %d: %s", domains, resp.Status, resp.Body)
	}
	return str(obj(resp.JSON, "certificate"), "id")
}

// waitMaterial polls the application material endpoint until the certificate is ready.
func (s *scenario) waitMaterial(domains []string, keyType, issuer string) apiResponse {
	body := map[string]any{"domains": domains, "key_type": keyType}
	if issuer != "" {
		body["issuer"] = issuer
	}
	var last apiResponse
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		last = s.app.do(http.MethodPost, "/v1/sync/certificates/tls-material", body)
		if last.Status == http.StatusOK && str(last.JSON, "cert_pem") != "" {
			return last
		}
		time.Sleep(2 * time.Second)
	}
	s.t.Fatalf("material for %v is not ready: status %d: %s\n%s", domains, last.Status, last.Body, s.certificateState(domains))
	return last
}

func (s *scenario) certificateIDFor(domains []string) string {
	resp := s.admin.must(http.MethodGet, "/v1/certificates?application_id="+s.applicationID, nil, http.StatusOK)
	for _, cert := range list(resp.JSON, "certificates") {
		sans, _ := json.Marshal(cert["normalized_sans"])
		if strings.Contains(string(sans), domains[0]) {
			return str(cert, "id")
		}
	}
	s.t.Fatalf("certificate for %v not found: %s", domains, resp.Body)
	return ""
}

func (s *scenario) certificateState(domains []string) string {
	resp := s.admin.do(http.MethodGet, "/v1/certificates?application_id="+s.applicationID, nil)
	var b strings.Builder
	for _, cert := range list(resp.JSON, "certificates") {
		sans, _ := json.Marshal(cert["normalized_sans"])
		if strings.Contains(string(sans), domains[0]) {
			fmt.Fprintf(&b, "certificate %s status=%s failure=%v %v\n", str(cert, "id"), str(cert, "status"), cert["failure_code"], cert["failure_message"])
			events := s.admin.do(http.MethodGet, "/v1/certificates/"+str(cert, "id")+"/events", nil)
			b.Write(events.Body)
		}
	}
	return b.String()
}

func (s *scenario) versions(certID string) []map[string]any {
	resp := s.admin.must(http.MethodGet, "/v1/certificates/"+certID+"/versions", nil, http.StatusOK)
	return list(resp.JSON, "versions")
}

func (s *scenario) version(certID string, number int) map[string]any {
	for _, v := range s.versions(certID) {
		if num(v, "version") == number {
			return v
		}
	}
	s.t.Fatalf("certificate %s has no version %d", certID, number)
	return nil
}

func (s *scenario) waitVersion(certID string, number int, status string) map[string]any {
	var found map[string]any
	waitFor(s.t, 4*time.Minute, fmt.Sprintf("certificate %s version %d %s", certID, number, status), func() error {
		for _, v := range s.versions(certID) {
			if num(v, "version") == number {
				found = v
				if str(v, "status") == status {
					return nil
				}
				if str(v, "status") == "failed" {
					s.t.Fatalf("version %d failed: %v", number, v)
				}
				return fmt.Errorf("status %s", str(v, "status"))
			}
		}
		return fmt.Errorf("version %d does not exist yet", number)
	})
	return found
}

// waitRevocation waits until Certhub reports the revocation at the CA as
// succeeded, and checks that Pebble lists the certificate as revoked.
func (s *scenario) waitRevocation(certID string, number int) {
	var serial string
	waitFor(s.t, 2*time.Minute, fmt.Sprintf("revocation of certificate %s version %d", certID, number), func() error {
		v := s.version(certID, number)
		serial = str(v, "serial_number")
		if str(v, "status") != "revoked" {
			return fmt.Errorf("version status %s", str(v, "status"))
		}
		if got := str(v, revocationStatusField); got != "succeeded" {
			return fmt.Errorf("%s=%s", revocationStatusField, got)
		}
		return nil
	})
	n, ok := new(big.Int).SetString(serial, 10)
	if !ok {
		s.t.Fatalf("serial %q is not decimal", serial)
	}
	status := s.h.pebbleGet("/cert-status-by-serial/" + n.Text(16))
	if !strings.Contains(strings.ToLower(string(status)), "revoked") {
		s.t.Fatalf("Pebble does not show serial %s as revoked: %s", serial, status)
	}
}

// waitTXTCleanup waits until the DNS cleanup jobs removed every TXT record.
func (s *scenario) waitTXTCleanup() {
	waitFor(s.t, 90*time.Second, "DNS-01 TXT cleanup", func() error {
		remaining, created, deleted, _ := s.h.txt.snapshot()
		if created == 0 {
			return fmt.Errorf("no TXT record was created")
		}
		if len(remaining) != 0 || deleted != created {
			return fmt.Errorf("%d TXT records remain (created %d, deleted %d)", len(remaining), created, deleted)
		}
		return nil
	})
}

func (s *scenario) saveResponseLog() {
	responseMu.Lock()
	defer responseMu.Unlock()
	_ = os.WriteFile(filepath.Join(s.h.artifacts, "api-responses.log"), responseLog.Bytes(), 0o600)
}

func requireArchiveFiles(t *testing.T, data []byte, names ...string) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("archive is not gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("archive is not tar: %v", err)
		}
		seen[filepath.Base(header.Name)] = true
	}
	for _, name := range names {
		if !seen[name] {
			t.Fatalf("archive has no %s (has %v)", name, seen)
		}
	}
}
