package workers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	acmedomain "github.com/torob/certhub/internal/acme"
	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
)

// orderReusingCA is an ACME CA that gives its pending order again for the same
// account and names, as some real CAs do.
type orderReusingCA struct {
	orders []*caOrder
	onWait func()
}

type caOrder struct {
	names []string
	order acmedomain.Order
	chain [][]byte
}

func (ca *orderReusingCA) find(match func(acmedomain.Order) bool) (*caOrder, error) {
	for _, entry := range ca.orders {
		if match(entry.order) {
			return entry, nil
		}
	}
	return nil, errors.New("acme order does not exist")
}

func (ca *orderReusingCA) CreateOrder(_ context.Context, params acmedomain.CreateOrderParams) (acmedomain.Order, error) {
	for _, entry := range ca.orders {
		if entry.order.Status != "valid" && slices.Equal(entry.names, params.Identifiers) {
			return entry.order, nil
		}
	}
	base := fmt.Sprintf("https://acme.test/order/%d", len(ca.orders)+1)
	entry := &caOrder{names: params.Identifiers, order: acmedomain.Order{URL: base, Status: "pending", FinalizeURL: base + "/finalize"}}
	for _, name := range params.Identifiers {
		entry.order.AuthorizationURLs = append(entry.order.AuthorizationURLs, base+"/authz/"+name)
	}
	ca.orders = append(ca.orders, entry)
	return entry.order, nil
}

func (ca *orderReusingCA) FetchOrder(_ context.Context, params acmedomain.FetchOrderParams) (acmedomain.Order, error) {
	entry, err := ca.find(func(o acmedomain.Order) bool { return o.URL == params.OrderURL })
	if err != nil {
		return acmedomain.Order{}, err
	}
	return entry.order, nil
}

func (ca *orderReusingCA) FetchAuthorization(_ context.Context, params acmedomain.FetchAuthorizationParams) (acmedomain.Authorization, error) {
	for _, entry := range ca.orders {
		if i := slices.Index(entry.order.AuthorizationURLs, params.AuthorizationURL); i >= 0 {
			id := params.AuthorizationURL
			return acmedomain.Authorization{URL: id, Status: "pending", Identifier: entry.names[i], DNSChallenge: &acmedomain.DNSChallenge{URL: id + "/challenge", Token: "token", TXTValue: "txt-" + id}}, nil
		}
	}
	return acmedomain.Authorization{}, errors.New("acme authorization does not exist")
}

func (ca *orderReusingCA) AcceptChallenge(context.Context, acmedomain.AcceptChallengeParams) error {
	return nil
}

func (ca *orderReusingCA) WaitOrder(ctx context.Context, params acmedomain.WaitOrderParams) (acmedomain.Order, error) {
	if hook := ca.onWait; hook != nil {
		ca.onWait = nil
		hook()
	}
	entry, err := ca.find(func(o acmedomain.Order) bool { return o.URL == params.OrderURL })
	if err != nil {
		return acmedomain.Order{}, err
	}
	if entry.order.Status == "pending" {
		entry.order.Status = "ready"
	}
	return entry.order, nil
}

func (ca *orderReusingCA) FinalizeOrder(_ context.Context, params acmedomain.FinalizeOrderParams) (acmedomain.CertificateBundle, error) {
	entry, err := ca.find(func(o acmedomain.Order) bool { return o.URL == params.OrderURL })
	if err != nil {
		return acmedomain.CertificateBundle{}, err
	}
	if entry.order.Status != "ready" {
		return acmedomain.CertificateBundle{}, errors.New("acme order is not ready")
	}
	if entry.chain, err = testCertificateChainFromCSR(params.CSRDER, nil); err != nil {
		return acmedomain.CertificateBundle{}, err
	}
	entry.order.Status, entry.order.CertificateURL = "valid", entry.order.URL+"/certificate"
	return acmedomain.CertificateBundle{CertificateURL: entry.order.CertificateURL, DERChain: entry.chain}, nil
}

func (ca *orderReusingCA) FetchCertificate(_ context.Context, params acmedomain.FetchCertificateParams) ([][]byte, error) {
	entry, err := ca.find(func(o acmedomain.Order) bool { return o.CertificateURL == params.CertificateURL })
	if err != nil {
		return nil, err
	}
	return entry.chain, nil
}

func (ca *orderReusingCA) RevokeCertificate(context.Context, acmedomain.RevokeCertificateParams) error {
	return nil
}

// postgresIssuance runs the worker with the real repositories in one
// transaction that is rolled back.
type postgresIssuance struct {
	ctx      context.Context
	tx       storage.Tx
	apps     appdomain.Repository
	certs    certificates.Repository
	ca       *orderReusingCA
	service  *CertificateIssuanceService
	issuerID string
}

func newPostgresIssuance(t *testing.T) *postgresIssuance {
	t.Helper()
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping issuance worker integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	migrationDB, err := migrations.OpenDB(url)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationDB.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, migrationDB); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(ctx, storage.Config{URL: url})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })

	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	seal := func(value, aad string) string {
		sealed, err := keys.SealDatabaseValue([]byte(value), aad)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	issuerRepo := issuerdomain.NewRepository(tx)
	issuer, err := issuerRepo.Create(ctx, issuerdomain.CreateIssuerParams{
		Name: "workers_pg_issuer", DirectoryURL: "https://acme.example.com/directory", ContactEmail: "workers@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	accountID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuerRepo.CreateACMEAccount(ctx, issuerdomain.CreateACMEAccountParams{
		ID: accountID, IssuerID: issuer.ID, Email: "workers@example.com", AccountURL: "https://acme.example.com/acct/workers-pg",
		PrivateKeyPEMEncrypted: seal("account-key", acmeAccountPrivateKeyAAD(accountID)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := issuerRepo.Update(ctx, issuer.ID, issuerdomain.UpdateIssuerParams{Status: storage.SetString(string(issuerdomain.StatusActive))}); err != nil {
		t.Fatal(err)
	}
	providerID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	dnsRepo := dnsdomain.NewRepository(tx)
	if _, err := dnsRepo.Create(ctx, dnsdomain.CreateProviderParams{
		ID: providerID, Name: "workers_pg_cloudflare", Type: dnsdomain.ProviderTypeCloudflare, ZoneMode: dnsdomain.ZoneModeManual,
		CredentialsEncrypted: seal(`{"api_token":"token"}`, dnsProviderCredentialsAAD(providerID)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsRepo.AddZone(ctx, dnsdomain.AddZoneParams{DNSProviderID: providerID, ZoneName: "workers-pg.example.com"}); err != nil {
		t.Fatal(err)
	}

	recorder := &challengeRecorder{visible: map[string]map[string]bool{}}
	p := &postgresIssuance{ctx: ctx, tx: tx, apps: appdomain.NewRepository(tx), certs: certificates.NewRepository(tx), ca: &orderReusingCA{}, issuerID: issuer.ID}
	p.service = &CertificateIssuanceService{
		Certificates: p.certs, Applications: p.apps, Issuers: issuerRepo, DNSProviders: dnsRepo, OrderManager: p.ca, Vault: &fakeVaultPKI{},
		Cloudflare: fakeCloudflareOperator{recorder: recorder}, ArvanCloud: fakeArvanCloudOperator{recorder: recorder}, KeySet: keys,
		PropagationTimeout: time.Second, PropagationPoll: time.Millisecond, TXTVisible: recorder.txtVisible,
	}
	return p
}

func (p *postgresIssuance) application(t *testing.T, name string) appdomain.Application {
	t.Helper()
	app, err := p.apps.Create(p.ctx, appdomain.CreateApplicationParams{Name: name, DisplayName: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.apps.AddDomainScope(p.ctx, appdomain.AddDomainScopeParams{ApplicationID: app.ID, Value: "*.workers-pg.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.apps.AddApplicationIssuer(p.ctx, appdomain.AddApplicationIssuerParams{ApplicationID: app.ID, IssuerID: p.issuerID}); err != nil {
		t.Fatal(err)
	}
	return app
}

// enqueue makes a certificate with an issuing version and its job.
func (p *postgresIssuance) enqueue(t *testing.T, applicationID string, reason certificates.IssuanceReason) (certificates.Certificate, certificates.CertificateVersion) {
	t.Helper()
	cert, err := p.certs.CreateOrReuse(p.ctx, certificates.CreateOrReuseCertificateParams{
		ApplicationID: applicationID, IssuerID: p.issuerID, NormalizedSANs: []string{"shop.workers-pg.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	version, err := p.certs.CreateIssuingVersion(p.ctx, certificates.CreateIssuingVersionParams{CertificateID: cert.ID, Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.certs.EnsureIssuanceJob(p.ctx, certificates.EnsureIssuanceJobParams{
		CertificateID: cert.ID, CertificateVersionID: &version.ID, Reason: certificates.JobReason(reason), NextRunAt: time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	return cert, version
}

func (p *postgresIssuance) run(t *testing.T, workerID string, cert certificates.Certificate) (certificates.IssuanceJob, error) {
	t.Helper()
	job, processed, err := p.service.CompleteNextIssuanceJob(p.ctx, workerID)
	if !processed || job.CertificateID != cert.ID {
		t.Fatalf("processed = %v, job of certificate %q, want %q (err %v)", processed, job.CertificateID, cert.ID, err)
	}
	return job, err
}

func (p *postgresIssuance) version(t *testing.T, id string) certificates.CertificateVersion {
	t.Helper()
	version, err := p.certs.GetVersion(p.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

// Two Applications ask for the same names, and the CA gives both the same
// order. Each version must get a certificate for its own key.
func TestSharedACMEOrderGivesEachVersionItsOwnCertificateWithPostgres(t *testing.T) {
	p := newPostgresIssuance(t)
	first, firstVersion := p.enqueue(t, p.application(t, "workers_pg_first").ID, certificates.IssuanceReasonInitialIssue)
	var secondVersion certificates.CertificateVersion
	// The second job finalizes the shared order while the first one waits.
	p.ca.onWait = func() {
		var second certificates.Certificate
		second, secondVersion = p.enqueue(t, p.application(t, "workers_pg_second").ID, certificates.IssuanceReasonInitialIssue)
		if job, err := p.run(t, "worker-2", second); err != nil || job.Status != certificates.JobStatusSucceeded {
			t.Fatalf("second job: status = %s, err = %v", job.Status, err)
		}
	}

	job, err := p.run(t, "worker-1", first)
	if err == nil || job.Status != certificates.JobStatusPending {
		t.Fatalf("first attempt: status = %s, err = %v; want a retry", job.Status, err)
	}
	if len(p.ca.orders) != 1 {
		t.Fatalf("the CA has %d orders, want one shared order", len(p.ca.orders))
	}
	if version := p.version(t, firstVersion.ID); version.Status != certificates.VersionStatusIssuing || version.CertPEM != nil {
		t.Fatalf("first attempt: version status = %s, has certificate = %v", version.Status, version.CertPEM != nil)
	}

	if _, err := p.tx.Exec(p.ctx, `update certificate_issuance_jobs set next_run_at = now() - interval '1 hour' where id = $1`, job.ID); err != nil {
		t.Fatal(err)
	}
	if job, err = p.run(t, "worker-1", first); err != nil || job.Status != certificates.JobStatusSucceeded {
		t.Fatalf("second attempt: status = %s, err = %v", job.Status, err)
	}
	for _, id := range []string{firstVersion.ID, secondVersion.ID} {
		version := p.version(t, id)
		if version.Status != certificates.VersionStatusValid {
			t.Fatalf("version status = %s", version.Status)
		}
		leafKey, err := keyFingerprint(parseTestPEMCertificates(t, *version.CertPEM)[0].PublicKey)
		if err != nil || leafKey != deref(version.KeyFingerprintSHA256) {
			t.Fatalf("leaf key = %s, version key = %s, err = %v", leafKey, deref(version.KeyFingerprintSHA256), err)
		}
	}
	if url := deref(p.version(t, firstVersion.ID).ACMEOrderURL); url != p.ca.orders[1].order.URL {
		t.Fatalf("order URL = %q, want the new order %q", url, p.ca.orders[1].order.URL)
	}
}

func TestQueuedIssuanceFollowsApplicationPermissionWithPostgres(t *testing.T) {
	disable := func(p *postgresIssuance, app appdomain.Application) error {
		_, err := p.apps.Update(p.ctx, app.ID, appdomain.UpdateApplicationParams{Status: storage.SetString(string(appdomain.StatusDisabled))})
		return err
	}
	for name, tt := range map[string]struct {
		reason certificates.IssuanceReason
		change func(*postgresIssuance, appdomain.Application) error
		code   string
	}{
		"unchanged": {reason: certificates.IssuanceReasonInitialIssue, change: func(*postgresIssuance, appdomain.Application) error { return nil }},
		"scope deleted": {reason: certificates.IssuanceReasonInitialIssue, code: "domain_not_authorized", change: func(p *postgresIssuance, app appdomain.Application) error {
			scopes, err := p.apps.ListDomainScopes(p.ctx, app.ID, storage.ListOptions{Limit: 1})
			if err != nil {
				return err
			}
			_, err = p.apps.DeleteDomainScope(p.ctx, app.ID, scopes[0].ID)
			return err
		}},
		"issuer removed": {reason: certificates.IssuanceReasonInitialIssue, code: "issuer_not_authorized", change: func(p *postgresIssuance, app appdomain.Application) error {
			_, err := p.apps.DeleteApplicationIssuer(p.ctx, app.ID, p.issuerID)
			return err
		}},
		"disabled, initial issue": {reason: certificates.IssuanceReasonInitialIssue, code: "application_disabled", change: disable},
		"disabled, renewal":       {reason: certificates.IssuanceReasonRenewal, change: disable},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPostgresIssuance(t)
			app := p.application(t, "workers_pg_permission")
			cert, version := p.enqueue(t, app.ID, tt.reason)
			if err := tt.change(p, app); err != nil {
				t.Fatal(err)
			}
			job, err := p.run(t, "worker-1", cert)
			stored := p.version(t, version.ID)
			if tt.code == "" {
				if err != nil || job.Status != certificates.JobStatusSucceeded || stored.Status != certificates.VersionStatusValid {
					t.Fatalf("job = %s, version = %s, err = %v", job.Status, stored.Status, err)
				}
				return
			}
			if err == nil || job.Status != certificates.JobStatusFailed || stored.Status != certificates.VersionStatusFailed || deref(stored.FailureCode) != tt.code {
				t.Fatalf("job = %s, version = %s (%s), err = %v", job.Status, stored.Status, deref(stored.FailureCode), err)
			}
			if len(p.ca.orders) != 0 {
				t.Fatal("an ACME order was created without permission")
			}
		})
	}
}

// The system Application has no allowlist entries. Its issuer comes from the
// server configuration.
func TestSystemApplicationIssuesWithoutAllowlistWithPostgres(t *testing.T) {
	p := newPostgresIssuance(t)
	app, err := p.apps.EnsureSystemApplication(p.ctx, appdomain.CreateApplicationParams{DisplayName: "Certhub Server"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.apps.ReplaceSystemDomainScopes(p.ctx, app.ID, "shop.workers-pg.example.com"); err != nil {
		t.Fatal(err)
	}
	cert, version := p.enqueue(t, app.ID, certificates.IssuanceReasonInitialIssue)
	if job, err := p.run(t, "worker-1", cert); err != nil || job.Status != certificates.JobStatusSucceeded || p.version(t, version.ID).Status != certificates.VersionStatusValid {
		t.Fatalf("job = %s, err = %v", job.Status, err)
	}
}
