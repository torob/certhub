package regression

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/internal/migrations"
	migrationfs "github.com/torob/certhub/migrations/postgres"
)

const (
	// selfCertIssuerName is the issuer of the server self certificate, as in
	// the production config (self_certificate.issuer).
	selfCertIssuerName = "letsencrypt_prod"
	secondIssuerName   = "letsencrypt_secondary"

	releaseSchemaVersion = 6
	currentSchemaVersion = 10
	// vaultIssuerSchemaVersion is the last migration of the group that added
	// vault issuers (00007 to 00009). Its down migration refuses while a
	// vault issuer exists. Later down migrations have no such guard, because
	// the servers of schema 9 support vault issuers.
	vaultIssuerSchemaVersion = 9
)

// upgradeApp is one application of the upgrade scenario.
type upgradeApp struct {
	name  string
	id    string
	token string
}

// upgradeCert is one certificate of the upgrade scenario.
type upgradeCert struct {
	label   string
	app     *upgradeApp
	domains []string
	keyType string
	issuer  string
	id      string
}

// TestE2EUpgradeFromRelease upgrades a database with real data from the
// released server (CERTHUB_E2E_OLD_BIN_DIR, v0.12.0) to the server of this
// tree, checks that nothing changed or broke, and rolls back to the release.
//
// Phase 1, release server: production-like data. The self certificate is on
// (as in production), two ACME issuers, three applications with and without
// certificates, a revoked version, a revocation that failed during an ACME
// outage, and certhub-cli runs of every released version in use.
// Phase 2, upgrade: "run --migrate" with the unchanged config, as the
// production compose file does. Every stored value must be unchanged, the
// allowlist backfill must keep each application working, automatic renewal
// and the self certificate must keep working, the old CLIs must keep working,
// the failed revocation must complete, and a vault issuer must work after a
// config change and a restart.
// Phase 3, rollback: the down migrations back to the release schema, then
// the release server again.
func TestE2EUpgradeFromRelease(t *testing.T) {
	requireE2E(t)
	oldBin := os.Getenv("CERTHUB_E2E_OLD_BIN_DIR")
	if os.Getenv("CERTHUB_E2E_UPGRADE") != "1" || oldBin == "" {
		t.Skip("set CERTHUB_E2E_UPGRADE=1 and CERTHUB_E2E_OLD_BIN_DIR (scripts/check-e2e-upgrade.sh) to run the upgrade test")
	}
	oldCLIs := map[string]string{"release": filepath.Join(oldBin, "certhub-cli")}
	for _, entry := range strings.Fields(os.Getenv("CERTHUB_E2E_OLD_CLIS")) {
		name, path, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("CERTHUB_E2E_OLD_CLIS entry %q must be name=path", entry)
		}
		oldCLIs[name] = path
	}

	h := newHarnessInfra(t)
	s := &scenario{h: h, t: t}
	t.Cleanup(s.saveResponseLog)
	u := &upgradeRun{s: s, h: h, t: t, oldBin: oldBin, oldCLIs: oldCLIs}
	steps := []struct {
		name string
		fn   func()
	}{
		{"release: database, admin, and production-like issuer", u.releaseSetup},
		{"release: DNS providers, applications, and certificates", u.releaseData},
		{"release: self certificate is issued", u.releaseSelfCertificate},
		{"release: revocation, and a revocation that fails during an ACME outage", u.releaseRevocations},
		{"release: certhub-cli of each released version", u.releaseCLIs},
		{"release: snapshot, then stop with no job left running", u.releaseSnapshotAndStop},
		{"upgrade: run --migrate with the unchanged production-like config", u.upgradeStart},
		{"upgrade: every stored value is unchanged", u.upgradeCompareSnapshot},
		{"upgrade: allowlist backfill keeps each application working", u.upgradeAllowlist},
		{"upgrade: automatic renewal and the self certificate keep working", u.upgradeRenewals},
		{"upgrade: the revocation that failed before the upgrade completes", u.upgradePendingRevocation},
		{"upgrade: old and new certhub-cli against the upgraded server", u.upgradeCLIs},
		{"upgrade: lifecycle and new certificates through both DNS providers", u.upgradeLifecycle},
		{"upgrade: vault issuer after a config change and a restart", u.upgradeVault},
		{"upgrade: no secret leaks and no unmocked egress", u.upgradeSecrets},
		{"rollback: down migrations refuse while a vault issuer exists", u.rollbackGuard},
		{"rollback: down migrations to the release schema, then the release server", u.rollbackToRelease},
	}
	for i, step := range steps {
		t.Logf("== upgrade step %d: %s", i+1, step.name)
		step.fn()
	}
}

type upgradeRun struct {
	s       *scenario
	h       *harness
	t       *testing.T
	oldBin  string
	oldCLIs map[string]string

	appA, appB, appC *upgradeApp
	certs            map[string]*upgradeCert
	systemAppID      string
	selfCertID       string
	selfCertBefore   []byte

	snapshot       map[string]certSnapshot
	appsBefore     map[string]string
	issuersBefore  map[string]map[string]any
	tokensBefore   map[string][]string
	auditTotal     int
	auditFirstIDs  []string
	prodIssuerID   string
	secondIssuerID string
	cliRuns        int
}

// certSnapshot is the stored state of one certificate.
type certSnapshot struct {
	fields   map[string]any
	versions []map[string]any
}

// Certificate fields that the upgrade must not change.
var snapshotCertFields = []string{"id", "application_id", "normalized_sans", "key_type", "issuer_id", "issuer_name", "status", "enabled"}

// Version fields that the upgrade must not change. The revocation fields
// are compared with their renamed names.
var snapshotVersionFields = []string{"id", "version", "status", "reason", "not_before", "not_after", "serial_number", "fingerprint_sha256", "key_fingerprint_sha256", "material_etag", "revocation_reason", "revoked_at"}

// Issuer response fields that this tree adds after the release. They are
// computed from other rows (the certificate count), not stored issuer values.
var issuerFieldsAddedAfterRelease = []string{"certificate_count"}

var revocationFieldRenames = map[string]string{
	"acme_revocation_status":          "issuer_revocation_status",
	"acme_revocation_attempts":        "issuer_revocation_attempts",
	"acme_revoked_at":                 "issuer_revoked_at",
	"acme_revocation_failure_code":    "issuer_revocation_failure_code",
	"acme_revocation_failure_message": "issuer_revocation_failure_message",
}

func (u *upgradeRun) releaseSetup() {
	u.h.writeServerConfig(serverConfigOptions{selfCertificate: true})
	u.h.prepareDatabase(u.oldBin)
	u.requireSchemaVersion(releaseSchemaVersion)
	// Production created its issuer with the bootstrap command.
	u.h.runServerCommandWith(u.oldBin, "bootstrap", "create-issuer", "--config", u.h.configPath,
		"--name", selfCertIssuerName, "--directory-url", "https://"+acmeHost+"/dir",
		"--contact-email", "pki@certhub-e2e.test", "--default")
	// The self certificate is not ready yet, so readiness waits for it later.
	u.h.startServer(u.oldBin, "/healthz")
	u.s.admin = u.h.loginAdmin()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(u.h.pebbleGet("/roots/0")) {
		u.t.Fatal("Pebble root is not PEM")
	}
	u.s.pebbleRoots = roots
}

func (u *upgradeRun) releaseData() {
	s := u.s
	s.dnsProviders()
	issuers := s.admin.must(http.MethodGet, "/v1/issuers?limit=100", nil, http.StatusOK)
	for _, issuer := range list(issuers.JSON, "issuers") {
		if str(issuer, "name") == selfCertIssuerName {
			u.prodIssuerID = str(issuer, "id")
			if issuer["default"] != true || str(issuer, "status") != "active" {
				u.t.Fatalf("bootstrap issuer = %v", issuer)
			}
		}
	}
	second := s.admin.must(http.MethodPost, "/v1/issuers", map[string]any{
		"name": secondIssuerName, "type": "acme", "directory_url": "https://" + acmeHost + "/dir",
		"status": "active", "renewal_window_seconds": 2592000, "contact_email": "pki@certhub-e2e.test",
	}, http.StatusCreated)
	u.secondIssuerID = str(obj(second.JSON, "issuer"), "id")

	u.appA = u.createApp("upgrade_app_a", []string{cloudflareZone, "*." + cloudflareZone, "*." + arvanCloudZone})
	u.appB = u.createApp("upgrade_app_b", []string{"*." + cloudflareZone})
	u.appC = u.createApp("upgrade_app_c", []string{"*." + arvanCloudZone})
	u.certs = map[string]*upgradeCert{}
	for _, c := range []*upgradeCert{
		{label: "A1", app: u.appA, domains: []string{cloudflareZone, "*." + cloudflareZone}, keyType: "ecdsa-p256"},
		{label: "A2", app: u.appA, domains: []string{"api." + arvanCloudZone}, keyType: "rsa-2048"},
		{label: "A3", app: u.appA, domains: []string{"sec." + cloudflareZone}, keyType: "ecdsa-p384", issuer: secondIssuerName},
		{label: "B1", app: u.appB, domains: []string{"b1." + cloudflareZone}, keyType: "ecdsa-p256"},
		{label: "B2", app: u.appB, domains: []string{"b2." + cloudflareZone}, keyType: "ecdsa-p256"},
	} {
		u.useApp(c.app)
		c.id = s.ensure(c.domains, c.keyType, c.issuer)
		u.certs[c.label] = c
	}
	for _, c := range u.certs {
		u.useApp(c.app)
		material := s.waitMaterial(c.domains, c.keyType, c.issuer)
		verifyChain(u.t, str(material.JSON, "cert_pem"), str(material.JSON, "chain_pem"), s.pebbleRoots, strings.Replace(c.domains[len(c.domains)-1], "*", "www", 1))
	}
	s.waitTXTCleanup()
}

func (u *upgradeRun) releaseSelfCertificate() {
	u.h.waitServerPath("/readyz", 3*time.Minute)
	path := filepath.Join(u.h.selfCertDir, "current", "fullchain.pem")
	data, err := os.ReadFile(path)
	if err != nil {
		u.t.Fatalf("self certificate was not written: %v", err)
	}
	u.selfCertBefore = data
	verifyChain(u.t, string(parsePEMCertificatesPEM(u.t, data)[0]), strings.Join(parsePEMCertificatesPEM(u.t, data)[1:], ""), u.s.pebbleRoots, selfCertHostname)
	apps := u.s.admin.must(http.MethodGet, "/v1/applications?limit=100", nil, http.StatusOK)
	for _, app := range list(apps.JSON, "applications") {
		if str(app, "name") == "certhub_server" {
			u.systemAppID = str(app, "id")
		}
	}
	if u.systemAppID == "" {
		u.t.Fatal("the certhub_server system application is missing")
	}
	certs := u.s.admin.must(http.MethodGet, "/v1/certificates?application_id="+u.systemAppID+"&limit=100", nil, http.StatusOK)
	if rows := list(certs.JSON, "certificates"); len(rows) == 1 {
		u.selfCertID = str(rows[0], "id")
	} else {
		u.t.Fatalf("system application certificates = %s", certs.Body)
	}
	u.s.waitTXTCleanup()
}

func (u *upgradeRun) releaseRevocations() {
	s := u.s
	// A2: a normal revocation that reaches Pebble.
	a2 := u.certs["A2"]
	v := s.version(a2.id, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+a2.id+"/versions/"+str(v, "id")+"/revoke", map[string]any{"reason": "superseded"}, http.StatusAccepted)
	u.waitRevocationStatus(a2.id, 1, "acme_revocation_status", "succeeded")

	// B1: the ACME CA is unreachable, so the revocation fails and waits for
	// a retry. The upgrade must keep this state and finish it later.
	b1 := u.certs["B1"]
	u.h.proxy.block(acmeHost+":443", true)
	v = s.version(b1.id, 1)
	s.admin.must(http.MethodPost, "/v1/certificates/"+b1.id+"/versions/"+str(v, "id")+"/revoke", map[string]any{"reason": "key_compromise"}, http.StatusAccepted)
	u.waitRevocationStatus(b1.id, 1, "acme_revocation_status", "failed")
}

func (u *upgradeRun) releaseCLIs() {
	for name, cli := range u.oldCLIs {
		out, code := u.runCLI(cli, u.appA.token, u.certs["A1"].domains, "ecdsa-p256", "")
		if code != 0 {
			u.t.Fatalf("release CLI %s failed (exit %d):\n%s", name, code, out)
		}
	}
}

func (u *upgradeRun) releaseSnapshotAndStop() {
	u.snapshot = u.snapshotCertificates("acme")
	if len(u.snapshot) != len(u.certs)+1 {
		u.t.Fatalf("snapshot has %d certificates, want %d (with the self certificate)", len(u.snapshot), len(u.certs)+1)
	}
	u.appsBefore = map[string]string{}
	apps := u.s.admin.must(http.MethodGet, "/v1/applications?limit=100", nil, http.StatusOK)
	for _, app := range list(apps.JSON, "applications") {
		u.appsBefore[str(app, "id")] = fmt.Sprintf("%s|%s|%s|%v|%v|%v", str(app, "name"), str(app, "status"), str(app, "system_kind"), app["domain_scope_count"], app["token_count"], app["certificate_count"])
	}
	u.issuersBefore = map[string]map[string]any{}
	issuers := u.s.admin.must(http.MethodGet, "/v1/issuers?limit=100", nil, http.StatusOK)
	for _, issuer := range list(issuers.JSON, "issuers") {
		delete(issuer, "updated_at")
		u.issuersBefore[str(issuer, "id")] = issuer
	}
	u.tokensBefore = map[string][]string{}
	for _, app := range []*upgradeApp{u.appA, u.appB, u.appC} {
		tokens := u.s.admin.must(http.MethodGet, "/v1/applications/"+app.id+"/tokens?limit=100", nil, http.StatusOK)
		for _, token := range list(tokens.JSON, "tokens") {
			u.tokensBefore[app.id] = append(u.tokensBefore[app.id], str(token, "id")+"|"+str(token, "status"))
		}
	}
	u.auditTotal, u.auditFirstIDs = u.auditState()
	// Stop only when no job runs: a job that runs during the stop keeps its
	// lease, and the next server could not claim it until the lease ends.
	waitFor(u.t, 2*time.Minute, "no running issuance job", func() error {
		var running int
		if err := u.h.queryRow(`select count(*) from certificate_issuance_jobs where status = 'running'`, nil, &running); err != nil {
			return err
		}
		if running != 0 {
			return fmt.Errorf("%d running jobs", running)
		}
		return nil
	})
	u.h.stopServer()
	var running int
	if err := u.h.queryRow(`select count(*) from certificate_issuance_jobs where status = 'running'`, nil, &running); err != nil || running != 0 {
		u.t.Fatalf("running jobs after the stop = %d, %v", running, err)
	}
}

func (u *upgradeRun) upgradeStart() {
	// The ACME CA is back. The revocation retry of B1 waits for its backoff:
	// move it one hour ahead, so the test can read the failed state first.
	u.h.proxy.block(acmeHost+":443", false)
	u.h.execSQL(`update certificate_issuance_jobs set next_run_at = now() + interval '1 hour' where reason = 'revocation_retry' and status = 'pending'`)
	// Time passes: every valid leaf is inside its renewal window now.
	u.h.execSQL(`update issuers set renewal_window_seconds = 100 * 86400`)
	// The production compose file runs "run --migrate" with the same config.
	u.h.startServer(u.h.binDir, "/healthz", "--migrate")
	u.requireSchemaVersion(currentSchemaVersion)
	u.h.waitServerPath("/readyz", 2*time.Minute)
	// The admin session from the release server still works.
	u.s.admin.must(http.MethodGet, "/v1/auth/me", nil, http.StatusOK)
	u.s.admin = u.h.loginAdmin()
}

func (u *upgradeRun) upgradeCompareSnapshot() {
	after := u.snapshotCertificates("issuer")
	for id, before := range u.snapshot {
		got, ok := after[id]
		if !ok {
			u.t.Fatalf("certificate %s is missing after the upgrade", id)
		}
		for _, field := range snapshotCertFields {
			// A renewal can start right after the start; the status can
			// then be "renewing". The versions below must still match.
			if field == "status" && before.fields["status"] == "ready" && got.fields["status"] == "renewing" {
				continue
			}
			if !reflect.DeepEqual(before.fields[field], got.fields[field]) {
				u.t.Fatalf("certificate %s field %s: %v before, %v after", id, field, before.fields[field], got.fields[field])
			}
		}
		for i, version := range before.versions {
			if i >= len(got.versions) {
				u.t.Fatalf("certificate %s lost version %v", id, version["version"])
			}
			for field, value := range version {
				if !reflect.DeepEqual(value, got.versions[i][field]) {
					u.t.Fatalf("certificate %s version %v field %s: %v before, %v after", id, version["version"], field, value, got.versions[i][field])
				}
			}
		}
	}
	// The revocation fields have only the new names now.
	b1 := u.version(u.certs["B1"].id, 1)
	if _, ok := b1["acme_revocation_status"]; ok {
		u.t.Fatal("the API still returns acme_revocation_status")
	}
	if str(b1, "issuer_revocation_status") != "failed" || str(b1, "issuer_revocation_failure_code") != "acme_revocation_failed" || num(b1, "issuer_revocation_attempts") < 1 {
		u.t.Fatalf("B1 version 1 after the upgrade = %v", b1)
	}
	apps := u.s.admin.must(http.MethodGet, "/v1/applications?limit=100", nil, http.StatusOK)
	got := map[string]string{}
	for _, app := range list(apps.JSON, "applications") {
		got[str(app, "id")] = fmt.Sprintf("%s|%s|%s|%v|%v|%v", str(app, "name"), str(app, "status"), str(app, "system_kind"), app["domain_scope_count"], app["token_count"], app["certificate_count"])
	}
	if !reflect.DeepEqual(u.appsBefore, got) {
		u.t.Fatalf("applications changed:\nbefore %v\nafter  %v", u.appsBefore, got)
	}
	issuers := u.s.admin.must(http.MethodGet, "/v1/issuers?limit=100", nil, http.StatusOK)
	for _, issuer := range list(issuers.JSON, "issuers") {
		before := u.issuersBefore[str(issuer, "id")]
		delete(issuer, "updated_at")
		// The test moved the renewal windows with SQL.
		delete(issuer, "renewal_window_seconds")
		delete(before, "renewal_window_seconds")
		// Response fields that this tree adds and the release does not
		// return. They are computed, not stored, so they are not a change of
		// stored values.
		for _, field := range issuerFieldsAddedAfterRelease {
			if _, ok := before[field]; ok {
				continue
			}
			if _, ok := issuer[field].(float64); !ok {
				u.t.Fatalf("issuer %s: %s = %v, want a number", str(issuer, "name"), field, issuer[field])
			}
			delete(issuer, field)
		}
		if !reflect.DeepEqual(before, issuer) {
			u.t.Fatalf("issuer changed:\nbefore %v\nafter  %v", before, issuer)
		}
	}
	for _, app := range []*upgradeApp{u.appA, u.appB, u.appC} {
		tokens := u.s.admin.must(http.MethodGet, "/v1/applications/"+app.id+"/tokens?limit=100", nil, http.StatusOK)
		var ids []string
		for _, token := range list(tokens.JSON, "tokens") {
			ids = append(ids, str(token, "id")+"|"+str(token, "status"))
		}
		if !reflect.DeepEqual(u.tokensBefore[app.id], ids) {
			u.t.Fatalf("tokens of %s changed: %v -> %v", app.name, u.tokensBefore[app.id], ids)
		}
	}
	total, firstIDs := u.auditState()
	if total < u.auditTotal {
		u.t.Fatalf("audit events: %d before, %d after", u.auditTotal, total)
	}
	// The oldest audit events are the same.
	if !reflect.DeepEqual(u.auditFirstIDs, firstIDs) {
		u.t.Fatalf("oldest audit events changed:\nbefore %v\nafter  %v", u.auditFirstIDs, firstIDs)
	}
}

func (u *upgradeRun) upgradeAllowlist() {
	want := map[*upgradeApp][]string{
		u.appA: {selfCertIssuerName, secondIssuerName},
		u.appB: {selfCertIssuerName},
		u.appC: {selfCertIssuerName},
	}
	for app, names := range want {
		resp := u.s.admin.must(http.MethodGet, "/v1/applications/"+app.id+"/issuers", nil, http.StatusOK)
		var got []string
		for _, entry := range list(resp.JSON, "issuers") {
			got = append(got, str(entry, "issuer_name"))
		}
		sort.Strings(got)
		sort.Strings(names)
		if !reflect.DeepEqual(got, names) {
			u.t.Fatalf("allowlist of %s after the upgrade = %v, want %v", app.name, got, names)
		}
	}
	var systemRows int
	if err := u.h.queryRow(`select count(*) from application_issuers where application_id = $1`, []any{u.systemAppID}, &systemRows); err != nil || systemRows != 0 {
		u.t.Fatalf("system application allowlist rows = %d, %v (it is exempt)", systemRows, err)
	}
	// Every existing certificate is still readable with the release tokens.
	for _, c := range u.certs {
		if c.label == "A2" || c.label == "B1" {
			continue // revoked
		}
		u.useApp(c.app)
		u.s.app.must(http.MethodPost, "/v1/sync/certificates/tls-material", u.criteria(c), http.StatusOK)
	}
	// The documented behavior change: an issuer that an application never
	// used is refused until an admin adds it.
	u.useApp(u.appB)
	u.s.app.expectError(http.MethodPost, "/v1/sync/certificates", map[string]any{"domains": []string{"b3." + cloudflareZone}, "key_type": "ecdsa-p256", "issuer": secondIssuerName}, http.StatusForbidden, "issuer_not_authorized")
}

func (u *upgradeRun) upgradeRenewals() {
	// The renewal worker runs at start; each leaf is inside its window.
	for _, label := range []string{"A1", "A3", "B2"} {
		u.s.waitVersion(u.certs[label].id, 2, "valid")
	}
	// The self certificate renews too, and its file changes.
	u.s.waitVersion(u.selfCertID, 2, "valid")
	path := filepath.Join(u.h.selfCertDir, "current", "fullchain.pem")
	waitFor(u.t, 2*time.Minute, "renewed self certificate file", func() error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(data) == string(u.selfCertBefore) {
			return errors.New("the file still holds the release certificate")
		}
		return nil
	})
	u.h.waitServerPath("/readyz", time.Minute)
	// Back to normal windows.
	for _, id := range []string{u.prodIssuerID, u.secondIssuerID} {
		u.s.admin.must(http.MethodPatch, "/v1/issuers/"+id, map[string]any{"renewal_window_seconds": 2592000}, http.StatusOK)
	}
	u.s.waitTXTCleanup()
}

func (u *upgradeRun) upgradePendingRevocation() {
	// The backoff ends now.
	u.h.execSQL(`update certificate_issuance_jobs set next_run_at = now() where reason = 'revocation_retry' and status = 'pending'`)
	u.waitRevocationStatus(u.certs["B1"].id, 1, "issuer_revocation_status", "succeeded")
	serial := str(u.version(u.certs["B1"].id, 1), "serial_number")
	u.s.requirePebbleRevoked(serial)
}

func (u *upgradeRun) upgradeCLIs() {
	clis := map[string]string{"new": u.h.binary("certhub-cli")}
	for name, path := range u.oldCLIs {
		clis[name] = path
	}
	for name, cli := range clis {
		// The certificate from before the upgrade, renewed by the new server.
		out, code := u.runCLI(cli, u.appA.token, u.certs["A1"].domains, "ecdsa-p256", "")
		if code != 0 {
			u.t.Fatalf("CLI %s with an existing certificate failed (exit %d):\n%s", name, code, out)
		}
		// A new certificate through the upgraded server.
		domains := []string{"cli-" + strings.ReplaceAll(name, ".", "-") + "." + cloudflareZone}
		out, code = u.runCLI(cli, u.appA.token, domains, "ecdsa-p256", "")
		if code != 0 {
			u.t.Fatalf("CLI %s with a new certificate failed (exit %d):\n%s", name, code, out)
		}
		// An issuer outside the allowlist.
		out, code = u.runCLI(cli, u.appB.token, []string{"b3." + cloudflareZone}, "ecdsa-p256", secondIssuerName)
		u.t.Logf("CLI %s with an issuer outside the allowlist: exit %d", name, code)
		if code == 0 || !strings.Contains(out, "issuer") {
			u.t.Fatalf("CLI %s with an issuer outside the allowlist: exit %d:\n%s", name, code, out)
		}
		if name == "new" && code != 4 {
			u.t.Fatalf("new CLI exit code for issuer_not_authorized = %d, want 4 (forbidden)", code)
		}
	}
	u.s.waitTXTCleanup()
}

func (u *upgradeRun) upgradeLifecycle() {
	s := u.s
	b1 := u.certs["B1"]
	s.admin.must(http.MethodPost, "/v1/certificates/"+b1.id+"/reissue", map[string]any{}, http.StatusAccepted)
	s.waitVersion(b1.id, 2, "valid")
	// After an admin adds the issuer, the request that was refused works.
	s.admin.must(http.MethodPost, "/v1/applications/"+u.appB.id+"/issuers", map[string]any{"issuer_id": u.secondIssuerID}, http.StatusCreated)
	u.useApp(u.appB)
	b3 := &upgradeCert{label: "B3", app: u.appB, domains: []string{"b3." + cloudflareZone}, keyType: "ecdsa-p256", issuer: secondIssuerName}
	b3.id = s.ensure(b3.domains, b3.keyType, b3.issuer)
	s.waitMaterial(b3.domains, b3.keyType, b3.issuer)
	// The application without certificates before the upgrade, ArvanCloud.
	u.useApp(u.appC)
	c1 := []string{"c1." + arvanCloudZone}
	s.ensure(c1, "rsa-3072", "")
	material := s.waitMaterial(c1, "rsa-3072", "")
	verifyChain(u.t, str(material.JSON, "cert_pem"), str(material.JSON, "chain_pem"), s.pebbleRoots, c1[0])
	s.waitTXTCleanup()
}

func (u *upgradeRun) upgradeVault() {
	// Adding a vault issuer needs outbound_http.vault.proxy here; the
	// release server refuses that key, so the config changes only now.
	u.h.stopServer()
	u.h.writeServerConfig(serverConfigOptions{selfCertificate: true, vaultProxy: true})
	u.h.startServer(u.h.binDir, "/readyz", "--migrate")
	u.s.admin = u.h.loginAdmin()
	u.useApp(u.appC)
	u.s.applicationID = u.appC.id
	u.s.admin.must(http.MethodPost, "/v1/applications/"+u.appC.id+"/domain-scopes", map[string]any{"value": "*." + vaultZone}, http.StatusCreated)
	u.s.vaultIssuer()
}

func (u *upgradeRun) upgradeSecrets() {
	u.s.requiredAuditActions = []string{"dns_provider_created", "issuer_created", "application_created", "domain_scope_created", "certificate_created", "certificate_revoked", "application_issuer_added", "issuer_credentials_replaced"}
	u.s.auditAndSecrets()
}

func (u *upgradeRun) rollbackGuard() {
	u.h.stopServer()
	err := u.gooseDownTo(releaseSchemaVersion)
	if err == nil {
		u.t.Fatal("down migrations ran while a vault issuer exists")
	}
	// The down migrations after 00009 run, and the 00009 guard refuses
	// before any change. The refusal must not leave the database half rolled
	// back: schema 9 is the complete schema of the vault issuer releases.
	u.requireSchemaVersion(vaultIssuerSchemaVersion)
}

func (u *upgradeRun) rollbackToRelease() {
	// An operator removes the vault issuer first, as the guard says.
	u.h.execSQL(`delete from application_issuers where issuer_id in (select id from issuers where type = 'vault')`)
	u.h.execSQL(`delete from certificates where issuer_id in (select id from issuers where type = 'vault')`)
	u.h.execSQL(`delete from issuers where type = 'vault'`)
	if err := u.gooseDownTo(releaseSchemaVersion); err != nil {
		u.t.Fatalf("down migrations: %v", err)
	}
	u.requireSchemaVersion(releaseSchemaVersion)
	u.h.writeServerConfig(serverConfigOptions{selfCertificate: true})
	u.h.startServer(u.oldBin, "/readyz")
	u.s.admin = u.h.loginAdmin()
	// The release server reads the data that the new server wrote.
	for _, label := range []string{"A1", "A3", "B1", "B2"} {
		c := u.certs[label]
		v2 := u.version(c.id, 2)
		if str(v2, "status") != "valid" {
			u.t.Fatalf("%s version 2 after the rollback = %v", label, v2)
		}
		u.useApp(c.app)
		u.s.app.must(http.MethodPost, "/v1/sync/certificates/tls-material", u.criteria(c), http.StatusOK)
	}
	b1 := u.version(u.certs["B1"].id, 1)
	if str(b1, "acme_revocation_status") != "succeeded" {
		u.t.Fatalf("B1 version 1 after the rollback = %v", b1)
	}
	out, code := u.runCLI(filepath.Join(u.oldBin, "certhub-cli"), u.appA.token, u.certs["A1"].domains, "ecdsa-p256", "")
	if code != 0 {
		u.t.Fatalf("release CLI after the rollback failed (exit %d):\n%s", code, out)
	}
	// Issuance works on the rolled-back release server.
	u.useApp(u.appC)
	c2 := []string{"c2." + arvanCloudZone}
	u.s.ensure(c2, "ecdsa-p256", "")
	u.s.waitMaterial(c2, "ecdsa-p256", "")
	u.s.waitTXTCleanup()
}

// --- helpers ---

func (u *upgradeRun) createApp(name string, scopes []string) *upgradeApp {
	resp := u.s.admin.must(http.MethodPost, "/v1/applications", map[string]any{
		"name": name, "display_name": name, "status": "active", "trusted_source_cidrs": []string{"127.0.0.1/32"},
	}, http.StatusCreated)
	app := &upgradeApp{name: name, id: str(obj(resp.JSON, "application"), "id")}
	for _, scope := range scopes {
		u.s.admin.must(http.MethodPost, "/v1/applications/"+app.id+"/domain-scopes", map[string]any{"value": scope}, http.StatusCreated)
	}
	token := u.s.admin.must(http.MethodPost, "/v1/applications/"+app.id+"/tokens", map[string]any{"name": "sync", "expires_at": nil}, http.StatusCreated)
	app.token = str(token.JSON, "token_value")
	return app
}

func (u *upgradeRun) useApp(app *upgradeApp) {
	u.s.app = &apiClient{h: u.h, token: app.token}
	u.s.applicationID = app.id
	u.s.appToken = app.token
}

func (u *upgradeRun) criteria(c *upgradeCert) map[string]any {
	body := map[string]any{"domains": c.domains, "key_type": c.keyType}
	if c.issuer != "" {
		body["issuer"] = c.issuer
	}
	return body
}

func (u *upgradeRun) version(certID string, number int) map[string]any {
	return u.s.version(certID, number)
}

func (u *upgradeRun) waitRevocationStatus(certID string, number int, field, want string) {
	waitFor(u.t, 3*time.Minute, fmt.Sprintf("%s=%s on certificate %s version %d", field, want, certID, number), func() error {
		v := u.s.version(certID, number)
		if got := str(v, field); got != want {
			return fmt.Errorf("%s=%q status=%s", field, got, str(v, "status"))
		}
		return nil
	})
}

// snapshotCertificates reads every certificate and its versions. prefix is
// the revocation field prefix of the server ("acme" for the release).
func (u *upgradeRun) snapshotCertificates(prefix string) map[string]certSnapshot {
	out := map[string]certSnapshot{}
	certs := u.s.admin.must(http.MethodGet, "/v1/certificates?limit=100", nil, http.StatusOK)
	for _, cert := range list(certs.JSON, "certificates") {
		snap := certSnapshot{fields: map[string]any{}}
		for _, field := range snapshotCertFields {
			snap.fields[field] = cert[field]
		}
		versions := u.s.versions(str(cert, "id"))
		sort.Slice(versions, func(i, j int) bool { return num(versions[i], "version") < num(versions[j], "version") })
		for _, version := range versions {
			v := map[string]any{}
			for _, field := range snapshotVersionFields {
				v[field] = version[field]
			}
			for oldName, newName := range revocationFieldRenames {
				name := newName
				if prefix == "acme" {
					name = oldName
				}
				v[newName] = version[name]
			}
			snap.versions = append(snap.versions, v)
		}
		out[str(cert, "id")] = snap
	}
	return out
}

func (u *upgradeRun) auditState() (int, []string) {
	// The list is newest first; the last page holds the oldest events.
	first := u.s.admin.must(http.MethodGet, "/v1/audit-events?limit=1", nil, http.StatusOK)
	total := num(obj(first.JSON, "pagination"), "total")
	offset := total - 20
	if offset < 0 {
		offset = 0
	}
	page := u.s.admin.must(http.MethodGet, fmt.Sprintf("/v1/audit-events?limit=20&offset=%d", offset), nil, http.StatusOK)
	var ids []string
	for _, event := range list(page.JSON, "audit_events") {
		ids = append(ids, str(event, "id"))
	}
	// Events written between the two reads move the window; compare the
	// oldest ten only.
	if len(ids) > 10 {
		ids = ids[len(ids)-10:]
	}
	return total, ids
}

func (u *upgradeRun) runCLI(cli, token string, domains []string, keyType, issuer string) (string, int) {
	u.cliRuns++
	outDir := filepath.Join(u.h.dir, fmt.Sprintf("cli-%d", u.cliRuns))
	issuerLine := ""
	if issuer != "" {
		issuerLine = fmt.Sprintf("    issuer: %q\n", issuer)
	}
	quoted := make([]string, len(domains))
	for i, d := range domains {
		quoted[i] = fmt.Sprintf("%q", d)
	}
	configPath := filepath.Join(u.h.dir, fmt.Sprintf("cli-%d.yaml", u.cliRuns))
	writeFile(u.t, configPath, []byte(fmt.Sprintf(`url: %q
sync:
  wait: true
  per_certificate_timeout: 4m
  poll_interval: 2s
certificates:
  - domains: [%s]
    key_type: %q
%s    out_dir: %q
`, u.h.clientURL(), strings.Join(quoted, ", "), keyType, issuerLine, outDir)), 0o600)
	cmd := exec.Command(cli, "run", "--once", "--config", configPath)
	cmd.Env = u.h.processEnv(append(u.h.cliProxyEnv(), "CERTHUB_TOKEN="+token)...)
	out, err := cmd.CombinedOutput()
	_ = os.WriteFile(filepath.Join(u.h.artifacts, fmt.Sprintf("cli-%d.log", u.cliRuns)), out, 0o600)
	u.s.cliOutput += string(out)
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		u.t.Fatal(err)
	}
	if code == 0 {
		certPEM, err := os.ReadFile(filepath.Join(outDir, "current", "cert.pem"))
		if err != nil {
			u.t.Fatalf("CLI %s wrote no cert.pem: %v\n%s", cli, err, out)
		}
		chainPEM, _ := os.ReadFile(filepath.Join(outDir, "current", "chain.pem"))
		verifyChain(u.t, string(certPEM), string(chainPEM), u.s.pebbleRoots, strings.Replace(domains[len(domains)-1], "*", "www", 1))
	}
	return string(out), code
}

func (u *upgradeRun) requireSchemaVersion(want int) {
	var got int
	if err := u.h.queryRow(`select max(version_id) from goose_db_version where is_applied`, nil, &got); err != nil {
		u.t.Fatal(err)
	}
	if got != want {
		u.t.Fatalf("schema version = %d, want %d", got, want)
	}
}

// gooseDownTo runs the down migrations, as an operator would with goose.
func (u *upgradeRun) gooseDownTo(version int64) error {
	db, err := migrations.OpenDB(u.h.databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	goose.SetLogger(goose.NopLogger())
	goose.SetBaseFS(migrationfs.FS)
	defer goose.SetBaseFS(nil)
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return goose.DownToContext(ctx, db, ".", version)
}

func (s *scenario) requirePebbleRevoked(serial string) {
	s.t.Helper()
	n, ok := newBigInt(serial)
	if !ok {
		s.t.Fatalf("serial %q is not decimal", serial)
	}
	status := s.h.pebbleGet("/cert-status-by-serial/" + n.Text(16))
	if !strings.Contains(strings.ToLower(string(status)), "revoked") {
		s.t.Fatalf("Pebble does not show serial %s as revoked: %s", serial, status)
	}
}

func parsePEMCertificatesPEM(t *testing.T, data []byte) []string {
	t.Helper()
	var out []string
	for _, cert := range parsePEMCertificates(t, data) {
		out = append(out, string(pemEncodeCertificate(cert.Raw)))
	}
	if len(out) == 0 {
		t.Fatal("no certificate in PEM data")
	}
	return out
}

// TestProductionServerConfigLoads loads the production server config
// (CERTHUB_E2E_PROD_SERVER_CONFIG) with the config loader of this tree, so an
// upgrade does not fail on a config key.
func TestProductionServerConfigLoads(t *testing.T) {
	path := os.Getenv("CERTHUB_E2E_PROD_SERVER_CONFIG")
	if path == "" {
		t.Skip("set CERTHUB_E2E_PROD_SERVER_CONFIG to the production server.yaml")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	env := func(name string) (string, bool) {
		switch {
		case strings.Contains(name, "KEY"):
			return base64.StdEncoding.EncodeToString(make([]byte, 32)), true
		case strings.Contains(name, "DATABASE"):
			return "postgres://certhub:secret@db.example/certhub", true
		case strings.Contains(name, "PROXY"):
			return "http://proxy.example.com:3128", true
		default:
			return "value", true
		}
	}
	cfg, err := config.Load(data, "/safe/server.yaml", config.LoadOptions{Env: env})
	if err != nil {
		t.Fatalf("the production config does not load: %v", err)
	}
	if cfg.OutboundHTTP.VaultProxy != "" {
		t.Fatalf("vault proxy = %q, want direct (no key in the production config)", cfg.OutboundHTTP.VaultProxy)
	}
	t.Logf("production config loads: self_certificate.sync_enabled=%v issuer=%s", cfg.SelfCertificate.SyncEnabled, cfg.SelfCertificate.Issuer)
}

func newBigInt(decimal string) (*big.Int, bool) {
	return new(big.Int).SetString(decimal, 10)
}

func pemEncodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
